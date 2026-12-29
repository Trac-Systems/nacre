"""08 §6.2 escrow, prefix pins and independently billed 05 objective tests."""
from dataclasses import dataclass, replace
from .consensus import Bounty, Pending
from .exam import exam_scorer
from .model import V
from .nbe import H, V1, i64, require, seq, u8, u32, u64, u128
from .rewards import apportion
from .scorer import Work, rn
from .upgrade import filing_fits


def reveal_fits(settings):
    # Protect the ordinary signed envelope and a single space-7 write
    # with both tag records and both signed gains present.
    signed_bytes = 65536
    units = 1000 + 16 * signed_bytes + 1000 + 64 * (32 + 557)
    return filing_fits(settings, signed_bytes, units)


@dataclass(frozen=True)
class BountyOpen:
    amount: int
    commitment: bytes
    ceiling: int
    minimum: int
    until: int
    reveal_by: int

    def encode(self):
        return (u8(22)+u128(self.amount)+self.commitment+u128(self.ceiling)+u64(self.minimum)
                + u64(self.until)+u64(self.reveal_by))

    def open(self, book, key, sender, h, budget):
        earliest = h + book.parameter(6, "TrialBlocks")
        latest = earliest + book.parameter(8, "BountyWindow")
        require(earliest <= self.until < self.reveal_by <= latest < 2**64 and self.minimum > 0)
        require(0 < self.ceiling <= budget//10)
        book.debit(sender, self.amount)
        contract = Contract(sender, self, Bounty(key, self.until, self.ceiling))
        contract.save(book, initial=True)


@dataclass(frozen=True)
class Contract:
    creator: bytes
    terms: BountyOpen
    reservation: Bounty
    models: tuple = ()
    gains: tuple | None = None

    def check_open(self, key, h):
        self.reservation.check_open(key, h)
        require(self.gains is None)

    def save(self, book, initial=False):
        key = self.reservation.id
        tags = seq((raw for raw, _ in self.reservation.tags), 2)
        body = self.creator+self.terms.encode()[1:]+tags+u8(self.gains is not None)+seq(map(i64, self.gains or ()), 2)
        book.store(7, key, body, owner=self.creator if initial else None, capacity=len(body)+2*(176+8) if initial else None)
        book.bounties[key] = self

    def tag(self, book, h, pos, fact, pair, rules, budget):
        cid, author, _, key = fact
        self.check_open(key, h)
        winner = dict(id=cid, author=author, bounty=key)
        updated = self.reservation.accept(h, pos, winner, pair.before, pair.after, rules, budget)
        replace(self, reservation=updated, models=self.models+((pair.before, pair.after),)).save(book)


def check_schedule(book, terms, splits=()):
    for proposal in book.proposals.values():
        activation = proposal.activation
        if (activation is not None and activation <= terms.reveal_by
                and not any(split.height == activation and split.proposal == proposal.id for split in splits)):
            checked = book.staged.get(proposal.id)
            if checked is None:
                raise Pending("10 §4 missing scheduled bounty terms")
            # The predecessor grammar authenticates the unchanged scorer and
            # proof formats. Test cost and dates stay pinned in the contract.
            require(reveal_fits(checked.settings), "incompatible scheduled bounty")


@dataclass(frozen=True)
class BountyReveal:
    key: bytes
    jobs: tuple

    def test(self):
        return V1+seq((seq(map(u32, ids), 4096)+u32(first) for ids, first in self.jobs), 16)

    def encode(self):
        return u8(23)+self.key+self.test()

    def preflight(self, book, h):
        require(self.key in book.bounties)
        contract = book.bounties[self.key]
        terms = contract.terms
        require(terms.until < h <= terms.reveal_by and contract.gains is None)
        require(H("bounty-test", self.test()) == terms.commitment)
        require(self.jobs and sum(len(ids) for ids, _ in self.jobs) <= 4096)
        for ids, first in self.jobs:
            require(first == len(ids)-128 >= 1 and max(ids) < V)
        total, checking = 0, 0
        lengths = tuple(len(ids) for ids, _ in self.jobs)
        for tag, models in zip(contract.reservation.tags, contract.models, strict=True):
            require(tag[0][80:144] == models[0].id+models[1].id, "bounty endpoints")
            for model in models:
                work = Work(model)
                total += work.cold+sum(map(work.prefix, lengths))
                checking += work.check_auxiliary(lengths)
        require(total <= terms.ceiling)
        return total, checking

    def score(self, book):
        def loss(model):
            scorer = exam_scorer(model)
            return rn(sum(scorer.score(ids, first) for ids, first in self.jobs), 128*len(self.jobs))
        contract = book.bounties[self.key]
        gains = tuple(loss(before)-loss(after) for before, after in contract.models)
        replace(contract, gains=gains).save(book)


@dataclass(frozen=True)
class BountySettle:
    key: bytes

    def encode(self):
        return u8(24)+self.key

    def settle(self, book, h, sender, grant):
        require(self.key in book.bounties)
        contract = book.bounties[self.key]
        terms = contract.terms
        revealed = contract.gains is not None
        require(revealed or h > terms.reveal_by)
        tags = contract.reservation.tags
        weights = contract.gains if revealed else (1,)*len(tags)
        shares = [(tag[48:80], gain) for (tag, _), gain in zip(tags, weights, strict=True)
                  if not revealed or gain >= terms.minimum]
        recipients = [author for author, _ in shares] if shares else [contract.creator]
        require(not grant or grant.permits(sender, *recipients), "bounty scope")
        refund = 0 if shares else terms.amount
        payees = []
        if shares:
            amounts = apportion(terms.amount, [w for _, w in shares])["pay"]
            for (author, _), n in zip(shares, amounts):
                book.credit(author, n)
                payees.append(author+u128(n))
        book.credit(contract.creator, refund)
        del book.bounties[self.key]
        book.remove(7, self.key)
        book.values[24, self.key] = V1+u64(h)+u8(revealed)+seq(payees, 2)+u128(refund)


def read(r, tag):
    if tag == 22:
        return BountyOpen(r.uint(16), r.take(32), r.uint(16), r.uint(8), r.uint(8), r.uint(8))
    key = r.take(32)
    if tag == 24:
        return BountySettle(key)
    r.version()
    return BountyReveal(key, tuple((tuple(r.items(lambda: r.uint(4), 4096, 4)), r.uint(4))
                                   for _ in range(r.count(16, 5))))
