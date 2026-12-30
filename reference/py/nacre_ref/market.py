"""08 §§6–7 and 14. Stake, provider and tab transitions and protected service evidence."""
from dataclasses import dataclass, replace

from .consensus import Pending
from .crypto import _ed_point, verify
from .guards import STOPS
from .history import Release
from .ledger import state_key
from .model import T, V
from .nbe import H, MAX_U64, Reader, V1, Z, blob, checked_net, option, require, u8, u32, u64, u128, varint
from .scorer import SCORER_SELECTOR, Work, make_scorer, scorer_definition
from .service import DELAY, EXIT, Provider, compatible, evidence_work, release_height, service_reserve

BOND, ESCROW = 100000000000, 1000000
RECENT, STABLE = "recent", "stable"


@dataclass(frozen=True)
class Stake:
    owner: bytes
    purpose: int
    amount: int
    delay: int
    release: int | None = None

    def save(self, book, key, initial=False):
        body = self.owner+u8(self.purpose)+u128(self.amount)+u64(self.delay)
        book.store(8, key, body+option(None if self.release is None else u64(self.release)),
                   owner=self.owner if initial else None, capacity=len(body)+9)
        book.stakes[key] = self

    def due(self):
        return self.release if self.release is not None else release_height(EXIT, self.delay, self.purpose == 1)


@dataclass(frozen=True)
class Record:
    provider: Provider
    epoch: int
    status: int = 0
    frozen: int = 0

    def save(self, book, owner, initial=False):
        p = self.provider
        body = owner+p.peer+p.kem+blob(p.signing)+u64(self.epoch)+p.stake+u8(self.status)+u64(self.frozen)
        book.store(16, owner, body, owner=owner if initial else None,
                   capacity=len(body)-len(blob(p.signing))+len(blob(bytes(1985))))
        book.providers[owner] = self


def active(book, owner, h):
    record = book.providers.get(owner)
    if record is None or record.status or h >= EXIT:
        return False
    stake = book.stakes.get(record.provider.stake)
    return bool(stake and stake.owner == owner and stake.purpose == 1 and stake.amount >= BOND
                and stake.release is None)


def exit_stake(book, key, h):
    stake = book.stakes[key]
    require(stake.release is None and h < EXIT)
    replace(stake, release=release_height(h, stake.delay, stake.purpose == 1)).save(book, key)
    owner = stake.owner
    record = book.providers.get(owner)
    if record and record.provider.stake == key and h >= record.frozen:
        replace(record, status=2).save(book, owner)


def enroll(book, h, owner, provider, update):
    from .crypto import rule_components
    old = book.providers.get(owner)
    require(update == (old is not None) and (not old or h >= old.frozen))
    stake = book.stakes.get(provider.stake)
    require(stake and stake.owner == owner and stake.purpose == 1 and stake.amount >= BOND
            and stake.release is None and book.values[8, provider.stake][2:34] == owner)
    require(all(who == owner or row.provider.stake != provider.stake for who, row in book.providers.items()))
    account = book.accounts[owner]
    components = set(rule_components(account.auth))
    if account.pending:
        components.update(rule_components(account.pending[0]))
    for (who, _), grant in book.sessions.items():
        if who == owner and grant.epoch == account.epoch and h < grant.expiry:
            for key in (grant.public, getattr(grant, "co_key", None)):
                if key:
                    components.update((key[1:-32], key[-32:]) if key[0] != 2 else (key[1:],))
    history = book.provider_history.get(owner, ())
    require(not old or old.epoch+1 == len(history))
    provider.enroll(h, history, components, reactivating=bool(old and old.status))
    if old and old.provider.stake != provider.stake and active(book, owner, h):
        exit_stake(book, old.provider.stake, h)
    Record(provider, len(history)).save(book, owner, not update)
    book.provider_history[owner] = history+(provider,)


@dataclass(frozen=True)
class Tab:
    client: bytes
    provider: bytes
    deposit: int
    expiry: int
    total_key: bytes

    def save(self, book, key, initial=False):
        body = self.client+self.provider+u128(self.deposit)+u64(self.expiry)+blob(self.total_key)
        book.store(12, key, body, owner=self.client if initial else None)
        book.tabs[key] = self


@dataclass(frozen=True)
class MarketAction:
    tag: int
    fields: bytes

    def encode(self):
        return u8(self.tag)+self.fields

    def apply(self, book, owner, new_id, h, net):
        from .nbe import Reader
        r = Reader(self.fields)
        tag = self.tag
        if tag == 25:
            stake = Stake(owner, r.uint(1), r.uint(16), r.uint(8))
            require(h < EXIT and 1 <= stake.delay <= DELAY)
            book.debit(owner, stake.amount)
            stake.save(book, new_id(8), True)
        elif tag in (26, 27):
            key = r.take(32)
            require(key in book.stakes and book.stakes[key].owner == owner)
            if tag == 26:
                exit_stake(book, key, h)
            else:
                stake = book.stakes.pop(key)
                require(h >= stake.due())
                book.credit(owner, stake.amount)
                book.remove(8, key)
        elif tag in (51, 52):
            provider = Provider(r.take(32), r.take(1216), _hybrid(r, book.parameter(6, "KeyBytes")), r.take(32))
            enroll(book, h, owner, provider, tag == 52)
        elif tag == 36:
            tab = Tab(owner, r.take(32), r.uint(16), r.uint(8), _hybrid(r, book.parameter(6, "KeyBytes")))
            require(active(book, tab.provider, h) and h < tab.expiry and tab.expiry+144 < 2**64)
            require((tab.total_key[:1], len(tab.total_key)) in ((b"\0", 1985), (b"\1", 65)))
            _ed_point(tab.total_key[-32:])
            book.debit(owner, tab.deposit)
            tab.save(book, new_id(12), True)
        else:
            if tag == 38:
                r.version()
                require(r.take(8) == net)
            key = r.take(32)
            require(key in book.tabs)
            tab = book.tabs[key]
            if tag == 37:
                amount = r.uint(16)
                require(owner == tab.client and h < tab.expiry)
                book.debit(owner, amount)
                replace(tab, deposit=tab.deposit+amount).save(book, key)
            else:
                total = 0
                if tag == 38:
                    require(owner == tab.provider and h < tab.expiry+144 and r.uint(8) > 0)
                    total = r.uint(16)
                    require(0 < total <= tab.deposit)
                    core = self.fields[:r.pos]
                    signature = _hybrid(r, book.parameter(6, "SigBytes"), signature=True)
                    verify(tab.total_key, signature, net, "tab-total", core)
                else:
                    require(tag == 39 and h >= tab.expiry+144)
                book.credit(tab.provider, total)
                book.credit(tab.client, tab.deposit-total)
                del book.tabs[key]
                book.remove(12, key)
        r.finish()


def _hybrid(r, cap, *, signature=False):
    """08 §5.1 and 09 §1. Check nested tags and widths before dispatch."""
    value = r.blob(cap)
    widths = (3374, 7921) if signature else (1985, 65)
    require(value and value[0] < 2 and len(value) == widths[value[0]], "nested hybrid encoding")
    return value


def read(r, tag, *, key_bytes=4096, sig_bytes=8192):
    start = r.pos
    if tag == 25:
        r.tag((0, 1))
        r.take(24)
    elif tag in (26, 27, 39):
        r.take(32)
    elif tag == 36:
        r.take(56)
        _hybrid(r, key_bytes)
    elif tag == 37:
        r.take(48)
    elif tag == 38:
        r.version()
        checked_net(r.take(8))
        r.take(56)
        _hybrid(r, sig_bytes, signature=True)
    elif tag in (51, 52):
        r.take(1248)
        _hybrid(r, key_bytes)
        r.take(32)
    else:
        require(tag == 53)
        return ProviderDispute.read(r, sig_bytes=sig_bytes)
    return MarketAction(tag, r.range_bytes(start, r.pos))


def budget(p):
    from .replay import prices

    return p.service_score_budget if p.service_score_budget is not None else prices(p.ancestor(max(0, p.height - 1))).block


def band(anchor, release):
    """Resolve the exact release and its channel under the checked anchor."""
    s, r = anchor.height, release.height
    require(0 <= r <= s < EXIT, "service release height")
    node = anchor.ancestor(r)
    require(Release(node.net, node.id, r, node.model.id) == release, "service release ancestry")
    if s - r < 16:
        return RECENT
    index = getattr(anchor, "release_index", None)
    require(index is not None and index.permits(release), "unprotected release")
    return STABLE


def deadline(anchor, release):
    end = anchor.height if band(anchor, release) == STABLE else release.height
    require(end <= MAX_U64 - 16, "service deadline headroom")
    return end + 16


def quote_deadline(anchor, releases, selected):
    wires = tuple(release.encode() for release in releases)
    require(1 <= len(wires) <= 4 and all(a < b for a, b in zip(wires, wires[1:]))
            and selected in releases, "quote releases")
    for release in releases:
        band(anchor, release)
    return deadline(anchor, selected)


def _anchor_room(anchor):
    from .capacity import PanelPrice, layout_work

    price = PanelPrice.of(layout_work(anchor.model.profile), founding=True)
    return budget(anchor) - price.forward_regular()


def protected(release, anchor):
    # Supported switches retain tokenizer, storage and scorer pins.
    if getattr(anchor, "release_index", None) is not None:
        band(anchor, Release(release.net, release.id, release.height, release.model.id))
        return (release.model.profile.definition_key == anchor.model.profile.definition_key
                and Work(release.model).service(32767) <= _anchor_room(anchor))
    return compatible(release.height, anchor.height, release.model.profile.tag, anchor.model.profile.tag,
                      release.model, budget(anchor), regular_reserve=service_reserve(anchor.model))


def historical_jobs(p, snapshot, h, *, filing_units=None):
    """10 §4. Use tab eligibility at S, outstanding stake at the preflight snapshot."""
    if not snapshot.stakes:
        return ()
    jobs = {}
    for s in range(max(0, h-16), h):
        anchor = p.ancestor(s)
        book = anchor.book
        def claim_survives(tab):
            if not (tab.deposit and s < tab.expiry and active(book, tab.provider, s)):
                return False
            key = book.providers[tab.provider].provider.stake
            stake = snapshot.stakes.get(key)
            original = book.stakes[key]
            return stake is not None and (stake.owner, stake.amount) == (original.owner, original.amount)

        if not any(map(claim_survives, book.tabs.values())):
            continue
        index = getattr(anchor, "release_index", None)
        recent = range(max(0, h-16), s+1)
        if index is None:
            fits = (anchor.ancestor(r) for r in recent)
            prices = (Work(release.model).service(32767) for release in fits if protected(release, anchor))
        else:
            from itertools import chain

            room = _anchor_room(anchor)
            maxima = getattr(anchor, "maxima", None)
            if maxima is not None and maxima.service.price <= room:
                prices = (maxima.service.price,)
            else:
                releases = chain(recent, (release.height for release in index.stable_choices()))
                prices = (Work(release.model).service(32767) for r in releases
                          if (release := anchor.ancestor(r)).model.profile.definition_key
                          == anchor.model.profile.definition_key)
                prices = (price for price in prices if price <= room)
        work = max(prices, default=0)
        if work:
            require(anchor.retain >= 16 and book.parameter(6, "BlockTx") >= 1
                    and book.parameter(8, "LargeTxBytes") >= 196608
                    and book.parameter(8, "LedgerProofBytes") >= 2097152, "historical service proof bounds")
            if filing_units is not None:
                filing_units.append(min(book.parameter(7, "FeeLimit"), book.parameter(8, "TxUnits")))
            jobs[s] = work
    return tuple(jobs.values())


def check_historical_service(p, snapshot, h, service, *, effective=None, settings=None, upgrade_check=False):
    """Keep the original service proof envelope usable under the next block's limits."""
    filing_units = [] if upgrade_check else None
    jobs = (historical_jobs(p, snapshot, h, filing_units=filing_units) if upgrade_check
            else historical_jobs(p, snapshot, h))
    if jobs:
        from .capacity import byte_limits
        from .network import capacity_rules
        from .parameters import defaults

        table = settings or p.book.settings or defaults()
        rules = p.controller.rules if settings is None else capacity_rules(table)
        body, _ = byte_limits(effective or p.controller.capacity, rules=rules)
        require(max(jobs) <= service, "historical service work")
        require(table[6, "Retain"][0] >= 16 and table[6, "BlockTx"][0] >= 1
                and table[8, "LargeTxBytes"][0] >= 196608 and table[8, "LedgerProofBytes"][0] >= 2097152
                and body >= table[8, "LargeTxBytes"][0] + 7, "historical service proof bounds")
        if filing_units:
            from .upgrade import filing_fits
            # Tag 53 may require either verdict's writes. Protect the full
            # origin two-verdict unit envelope, bounded by its standalone bill.
            require(filing_fits(table, 196608, max(filing_units), large=True), "historical service filing units")


def _release(r):
    start = r.pos
    r.version()
    checked_net(r.take(8))
    r.take(72)
    return r.range_bytes(start, r.pos)


def _cost(prices, n, m):
    require(all(0 <= price < 2**128 for price in prices) and n >= 0 and m >= 0, "bill inputs")
    raw = prices[0]*n+prices[1]*m
    require(raw < 2**256, "bill overflow")
    quotient, remainder = divmod(raw, 1000000)
    cost = quotient + bool(remainder)
    require(cost < 2**128)
    return cost


@dataclass(frozen=True)
class Quote:
    wire: bytes
    net: bytes
    owner: bytes
    epoch: int
    peer: bytes
    releases: tuple
    prices: tuple
    context: int
    maximum: int
    until: int

    @classmethod
    def decode(cls, wire):
        r = Reader(wire)
        r.version()
        net, owner, epoch, peer = checked_net(r.take(8)), r.take(32), r.uint(8), r.take(32)
        releases = tuple(Release.decode(raw) for raw in r.items(lambda: _release(r), 4, 82, True))
        prices = r.uint(16), r.uint(16)
        context, maximum = r.uint(4), r.uint(4)
        r.take(4)
        until = r.uint(8)
        r.finish()
        require(releases and 1 <= maximum < context <= T, "quote context")
        return cls(wire, net, owner, epoch, peer, releases, prices, context, maximum, until)


@dataclass(frozen=True)
class Request:
    wire: bytes
    net: bytes
    tab: bytes
    sequence: int
    owner: bytes
    epoch: int
    anchor: bytes
    release: Release
    quote: bytes
    prompt: tuple
    seed: bytes | None
    limit: int
    maxima: tuple

    @classmethod
    def decode(cls, wire):
        r = Reader(wire)
        r.version()
        net, tab, sequence = checked_net(r.take(8)), r.take(32), r.uint(8)
        owner, epoch, anchor = r.take(32), r.uint(8), r.take(32)
        release, quote = Release.decode(_release(r)), r.take(32)
        prompt = tuple(r.items(lambda: r.uint(4), T, 4))
        seed, limit = r.option(lambda: r.take(32)), r.uint(4)
        maxima = r.uint(16), r.uint(16)
        r.finish()
        require(sequence > 0 and prompt and limit and len(prompt)+limit <= 32768
                and max(prompt) < V, "request limits")
        return cls(wire, net, tab, sequence, owner, epoch, anchor, release, quote, prompt, seed, limit, maxima)


def _quoted_request(quote, request):
    require((request.net, request.owner, request.epoch, request.quote)
            == (quote.net, quote.owner, quote.epoch, H("provider-quote", quote.wire)), "quote binding")
    require(request.release in quote.releases and request.limit <= quote.maximum
            and len(request.prompt) + request.limit <= quote.context
            and all(a <= b for a, b in zip(quote.prices, request.maxima, strict=True)), "quoted limits")


def _quoted_anchor(anchor, quote, request, *, anchor_id=None):
    book, height = anchor.book, anchor.height
    require((anchor.id if anchor_id is None else anchor_id) == request.anchor and anchor.net == request.net
            and height <= quote.until and active(book, quote.owner, height), "service anchor")
    record = book.providers[quote.owner]
    require(record.epoch == quote.epoch and record.provider.peer == quote.peer, "service epoch")
    tab = book.tabs.get(request.tab)
    require(tab and tab.provider == quote.owner and height < tab.expiry <= MAX_U64 - 144, "service tab")
    filing = quote_deadline(anchor, quote.releases, request.release)
    for release in quote.releases:
        require(protected(anchor.ancestor(release.height), anchor), "service release compatibility")
    bill = _cost(quote.prices, len(request.prompt), request.limit)
    require(bill <= tab.deposit, "tab deposit")
    return record, tab, filing, bill


@dataclass(frozen=True)
class FilingEnvelope:
    """Local planned signed framing, larger verdict writes, and fee authority."""

    framing_bytes: int
    write_units: int
    fee_rate: int
    fee_balance: int
    escrow_balance: int

    def check(self, action_bytes, settings, *, escrow_pays_fees=False):
        require(min(self.framing_bytes, self.write_units, self.fee_balance, self.escrow_balance) >= 0
                and self.fee_rate > 0 and action_bytes > 0, "filing envelope")
        size = self.framing_bytes + action_bytes
        units = 2000 + 16 * size + self.write_units
        require(size <= min(196608, settings[8, "LargeTxBytes"][0])
                and units <= min(8000000, settings[8, "TxUnits"][0], settings[7, "FeeLimit"][0]),
                "service filing capacity")
        fee = units * self.fee_rate
        require(fee <= self.fee_balance and self.escrow_balance >= ESCROW + (fee if escrow_pays_fees else 0),
                "service filing funding")
        return size, units


@dataclass(frozen=True)
class ServicePlan:
    request: Request
    quote: Quote
    signing: bytes
    total_key: bytes
    filing_until: int
    redeem_before: int
    maximum_bill: int
    maximum_work: int
    deposit: int


def preflight_purchase(anchor, quote_core, quote_signature, request_wire, authority, *, remaining, wait=2016,
                       recent=False, remaining_work=None, switch_tables=(), escrow_pays_fees=False):
    """Check a protected plan locally before private negotiation or disclosure."""
    quote, request = Quote.decode(quote_core), Request.decode(request_wire)
    _quoted_request(quote, request)
    record, tab, filing, bill = _quoted_anchor(anchor, quote, request)
    require(anchor.release_index is not None, "stable service profile")
    if recent:
        require(band(anchor, request.release) == RECENT, "recent release required")
    else:
        require(anchor.release_index.select(wait) == request.release, "quote lacks selected stable release")
    verify(record.provider.signing, quote_signature, quote.net, "provider-announce", quote.wire)
    require(0 <= bill <= remaining <= tab.deposit, "remaining tab funds")
    require(anchor.height < filing <= MAX_U64 - 4032, "filing time")
    model = anchor.ancestor(request.release.height).model
    definition, selector = _service_scoring(anchor)
    require(definition == scorer_definition(model.profile) and selector == SCORER_SELECTOR, "service scorer")
    work = Work(model).service(len(request.prompt) + request.limit - 1)
    ceilings = (budget(anchor),) if remaining_work is None else (budget(anchor), remaining_work)
    require(work <= min(ceilings), "service work capacity")
    # Tag, fixed receipt fields, response signature, exact request and quote,
    # quote signature, maximum Generation, and disputed position.
    signature_bytes = len(quote_signature)
    require(signature_bytes in (3374, 7921), "provider signature width")
    generation_bytes = len(varint(request.limit)) + 4 * request.limit + 1
    signature_frame = len(varint(signature_bytes)) + signature_bytes
    evidence = 1 + 324 + len(request.wire) + len(quote.wire) + 2 * signature_frame + generation_bytes + 4
    for table in (anchor.book.settings, *switch_tables):
        authority.check(evidence, table, escrow_pays_fees=escrow_pays_fees)
    return ServicePlan(request, quote, record.provider.signing, tab.total_key, filing, tab.expiry + 144,
                       bill, work, tab.deposit)


@dataclass(frozen=True)
class TabJournal:
    """Local serial state with a durable write before each visible advancement."""

    net: bytes
    tab: bytes
    sequence: int = 0
    total: int = 0
    request: bytes | None = None
    result: tuple | None = None
    signed_total: tuple | None = None
    pending: bool = False
    paused: bool = False

    def _save(self, persist, **fields):
        state = replace(self, **fields)
        persist(state)
        return state

    def begin(self, plan, persist):
        request = plan.request
        require(not self.paused and (request.net, request.tab) == (self.net, self.tab), "tab journal domain")
        if self.request is not None and request.sequence == (self.sequence + int(self.pending)):
            if request.wire == self.request:
                return self
            return self._save(persist, paused=True)
        require(not self.pending and request.sequence == self.sequence + 1 <= MAX_U64, "outstanding tab sequence")
        return self._save(persist, request=request.wire, result=None, pending=True)

    def complete(self, plan, output, receipt, signature, persist):
        request, quote = plan.request, plan.quote
        require(not self.paused and self.request == request.wire, "outstanding request")
        r = Reader(output)
        ids = r.items(lambda: r.uint(4), request.limit, 4)
        reason = r.tag((0, 1))
        r.finish()
        require(ids and max(ids) < V and STOPS.isdisjoint(ids[:-1])
                and ((reason == 0 and ids[-1] in STOPS) or
                     (reason == 1 and len(ids) == request.limit and ids[-1] not in STOPS)), "service output")
        cost = _cost(quote.prices, len(request.prompt), len(ids))
        expected = (V1 + request.net + request.owner + u64(request.epoch) + request.anchor + request.release.encode()
                    + request.tab + u64(request.sequence) + H("infer-request", request.wire) + H("infer-output", output)
                    + u32(len(request.prompt)) + u32(len(ids)) + u128(quote.prices[0]) + u128(quote.prices[1]) + u128(cost))
        require(cost <= plan.maximum_bill and expected == receipt, "service receipt")
        verify(plan.signing, signature, self.net, "provider-response", receipt)
        result = (output, receipt, signature, cost)
        if self.result is not None:
            return self if result == self.result else self._save(persist, paused=True)
        require(self.pending, "no pending tab request")
        return self._save(persist, result=result)

    def acknowledge(self, plan, total, signature, persist):
        require(not self.paused and self.request == plan.request.wire and self.result is not None, "tab reconciliation")
        if not self.pending:
            return self if self.signed_total == (total, signature) else self._save(persist, paused=True)
        sequence = self.sequence + 1
        amount = self.total + self.result[-1]
        require(amount <= plan.deposit, "tab deposit")
        require(total == V1 + self.net + self.tab + u64(sequence) + u128(amount), "cumulative tab total")
        verify(plan.total_key, signature, self.net, "tab-total", total)
        return self._save(persist, sequence=sequence, total=amount, signed_total=(total, signature), pending=False)


def _service_scoring(anchor):
    """Resolve the scorer pins from the checked service anchor."""
    data = anchor.book.active_data
    if not data:
        # Genesis checkpoints use the built-in pins for their authenticated profile.
        return scorer_definition(anchor.model.profile), SCORER_SELECTOR

    from .nbe import Reader
    from .staging import DIRECT, authenticated

    def load(kind, digest):
        key = kind, digest
        raw = data.get(key)
        if not authenticated(key, raw):
            raise Pending("14 §5 anchor scoring definition")
        return raw

    rules = Reader(load(41, anchor.rules))
    rules.version()
    rules.take(32)
    roots = {kind: rules.take(32) for kind in DIRECT}
    formats = Reader(load(42, roots[42]))
    formats.version()
    selectors = {}
    for _ in range(formats.count(16, 35)):
        file, selector = formats.uint(1), formats.uint(2)
        formats.take(32)
        selectors[file] = selector
    require(3 in selectors, "anchor scorer selector")
    selector = SCORER_SELECTOR if selectors[3] == 10 else selectors[3]
    return load(36, roots[36]), selector


@dataclass(frozen=True)
class ProviderDispute:
    fields: bytes
    receipt: bytes
    signature: bytes
    request: bytes
    quote: bytes
    quote_sig: bytes
    output: bytes
    position: int

    def encode(self):
        return u8(53)+self.fields

    @classmethod
    def read(cls, r, *, sig_bytes=8192):
        start = r.pos
        r.version()
        checked_net(r.take(8))
        r.take(32+8+32)
        _release(r)
        r.take(32+8+64+8+48)
        receipt = r.range_bytes(start, r.pos)
        signature = _hybrid(r, sig_bytes, signature=True)
        begin = r.pos
        r.version()
        checked_net(r.take(8))
        r.take(32+8+32+8+32)
        _release(r)
        r.take(32)
        r.skip(4*r.count(T, 4))
        r.option(lambda: r.take(32))
        r.take(4+32)
        request = r.range_bytes(begin, r.pos)
        begin = r.pos
        r.version()
        checked_net(r.take(8))
        r.take(32+8+32)
        r.items(lambda: _release(r), 4, 82, True)
        r.take(32+12+8)
        quote = r.range_bytes(begin, r.pos)
        quote_sig = _hybrid(r, sig_bytes, signature=True)
        begin = r.pos
        r.skip(4*r.count(T, 4)+1)
        output = r.range_bytes(begin, r.pos)
        position = r.uint(4)
        return cls(r.range_bytes(start, r.pos), receipt, signature, request, quote, quote_sig, output, position)

    def preflight(self, p, book, reporter, h):
        o = Reader(self.output)
        ids = o.items(lambda: o.uint(4), T, 4)
        reason = o.uint(1)
        o.finish()
        pos = self.position
        require(pos < len(ids) and book.spendable(reporter) >= ESCROW, "position or escrow")
        request = Request.decode(self.request)
        quote = Quote.decode(self.quote)
        net, owner, epoch, anchor_id = request.net, request.owner, request.epoch, request.anchor
        tab_id, number, version = request.tab, request.sequence, request.release.encode()
        prompt, seed, limit, prices = list(request.prompt), request.seed, request.limit, quote.prices
        require(len(prompt)+len(ids) <= 32768 and max(ids) < V, "evidence output bounds")
        request_hash, output_hash = H("infer-request", self.request), H("infer-output", self.output)
        require(self.receipt[2:10] == net and self.receipt[-120:-56] == request_hash+output_hash)
        _quoted_request(quote, request)
        released = request.release.height
        require(released < h, "service filing height")
        if p is None:
            raise Pending("14 §5 service history")
        first = max(released, h - 16)
        s = next((height for height in range(first, len(p.ids)) if p.ids[height] == anchor_id), None)
        require(s is not None, "service anchor ancestry")
        anchor = p.ancestor(s)
        record, _, filing, _ = _quoted_anchor(anchor, quote, request, anchor_id=p.ids[s])
        require(s < h <= filing and h <= MAX_U64 - 4032, "service filing deadline")
        past = anchor.book
        model = anchor.ancestor(released).model
        verify(record.provider.signing, self.quote_sig, net, "provider-announce", self.quote)
        verify(record.provider.signing, self.signature, net, "provider-response", self.receipt)
        stake_id = record.provider.stake
        stake = book.stakes.get(stake_id)
        require(stake and stake.owner == owner and stake.amount == past.stakes[stake_id].amount)
        did = H("dispute-id", owner+stake_id+request_hash+output_hash+u32(pos))
        require((20, did) not in book.values)
        work = evidence_work(model, released, s, h, prompt, limit, ids, pos, filing_deadline=filing)
        require(work <= budget(anchor))
        checking = Work(model).check_auxiliary((len(prompt)+pos,), check_load=past.parameter(6, "CheckLoad"))
        expected = (V1+net+owner+u64(epoch)+anchor_id+version+tab_id+u64(number)+request_hash+output_hash
                    + u32(len(prompt))+u32(len(ids))+u128(prices[0])+u128(prices[1]))
        try:
            billed = _cost(prices, len(prompt), len(ids))
        except ValueError:
            billed = None

        def violation():
            definition, selector = _service_scoring(anchor)
            scorer = make_scorer(model, definition, scorer_selector=selector)
            predicted = scorer.predict(prompt+ids[:pos]).choose(seed, pos)
            framing = (len(ids) <= limit and STOPS.isdisjoint(ids[:-1]) and
                       ((ids[-1] in STOPS and reason == 0) or
                        (ids[-1] not in STOPS and reason == 1 and len(ids) == limit)))
            return (predicted != ids[pos] or not framing or self.receipt[:-16] != expected
                    or int.from_bytes(self.receipt[-16:], "little") != billed)

        def verdict(bad):
            after = book.copy()
            reward = burned = 0
            if bad:
                del after.stakes[stake_id]
                after.remove(8, stake_id)
                reward = stake.amount//2
                burned = stake.amount-reward
                after.credit(reporter, reward)
                current = after.providers[owner]
                other = current.provider.stake
                if (other in after.stakes and after.stakes[other].release is None and h < EXIT):
                    exit_stake(after, other, h)
                replace(current, status=1, frozen=max(current.frozen, h+4032)).save(after, owner)
            else:
                after.debit(reporter, ESCROW)
                after.credit(owner, ESCROW)
            after.values[20, did] = V1+u64(h)+stake_id+reporter+u8(bad)+u128(reward)+u128(burned)
            key = state_key(20, did)
            after.values[21, u64(h+17)+u8(20)+key] = V1+u8(2)+u128(0)+Z
            after.dispute_due[h+17, key] = did
            return after, burned

        return work, checking, violation, verdict(False), verdict(True)
