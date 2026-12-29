"""08 §§6.1, 6.3, 6.4. Deferred principal, named accounts and issued assets."""
from dataclasses import dataclass, replace
from hashlib import sha256
import re

from .fees import MIN_ACCOUNT_BALANCE, NEW_ACCOUNT_WORK
from .nbe import H, Reader, Z, option, require, string, u8, u64, u128

OPEN = {9: 4, 10: 4, 13: 5, 16: 6, 19: 18}
CLAIMS = {11: 4, 12: 4, 14: 5, 15: 5, 17: 6, 18: 6, 20: 18, 21: 18}
YEAR, GRACE = 52560, 4320


@dataclass(frozen=True)
class Payment:
    tag: int
    fields: bytes

    def encode(self):
        return u8(self.tag)+self.fields

    @classmethod
    def read(cls, r, tag):
        start = r.pos
        if tag == 0:
            r.take(80)
        elif tag == 1:
            r.take(32)
            r.take(48*r.count(256, 48))
        elif tag in OPEN:
            r.take(80)
            if tag == 10:
                r.tag((0, 1))
                r.take(32)
            r.take({9: 8, 10: 8, 13: 40, 16: 24, 19: 24}[tag])
        elif tag in CLAIMS:
            r.take(32)
            if tag == 11:
                r.option(lambda: r.blob(64))
        elif 28 <= tag <= 31:
            r.string(63)
            r.take(1 if tag <= 29 else 32)
        elif tag == 32:
            unique = r.boolean()
            if not unique:
                r.take(1)
            r.option(lambda: r.take(8 if unique else 16))
            r.option(lambda: r.take(32))
            r.take(32)
        elif tag == 33:
            r.take(80)
            r.option(lambda: r.take(32))
        elif tag == 34:
            r.take(48)
        else:
            require(tag == 35)
            r.take(32)
            r.option(lambda: r.take(32))
        return cls(tag, r.range_bytes(start, r.pos))


@dataclass(frozen=True)
class Asset:
    kind: bytes
    unique: bool
    cap: int | None
    authority: bytes | None
    metadata: bytes
    outstanding: int = 0
    issued: int = 0

    def save(self, book, key, sender=None):
        require(key != Z)
        body = self.kind+option(self.authority)+self.metadata+u128(self.outstanding)+u64(self.issued)
        if sender is None:
            book.resize(10, key, body)
        else:
            book.store(10, key, body, owner=sender)
        book.assets[key] = self


@dataclass(frozen=True)
class Holding:
    creator: bytes
    action: Payment
    asset: bytes
    total: int
    to: bytes
    dates: tuple
    arbiter: bytes | None = None
    paid: int = 0

    def save(self, book, key, initial=False):
        space = OPEN[self.action.tag]
        body = self.creator+(self.action.encode() if space == 4 else self.action.fields)
        if space in (6, 18):
            body += u128(self.paid)
        book.store(space, key, body, owner=self.creator if initial else None)
        book.holdings[key] = self

    def blockers(self, h):
        yield self.creator
        if self.action.tag in (10, 13) and h >= self.dates[0]:
            return
        yield self.to
        if self.arbiter:
            yield self.arbiter


def blockers(book, h):
    for holding in book.holdings.values():
        yield from holding.blockers(h)
    for asset in book.assets.values():
        if asset.authority:
            yield asset.authority
    for (space, key), raw in book.values.live.items():
        if space == 2:
            yield key[:32]
        elif space == 9 and h < int.from_bytes(raw[-8:], "little")+GRACE:
            yield raw[-72:-40]
        elif space == 11:
            yield raw[66:98]


class Step:
    """Reserve each funding step before any same-step proceeds or deposit returns."""
    def __init__(self, book, sender, grant, spent):
        self.book, self.sender, self.grant, self.spent = book, sender, grant, spent
        self.opening = book.spendable(sender)
        self.debits = {}
        self.created = []

    def creation_work(self):
        """NEW_ACCOUNT_WORK once per absent native recipient this step creates."""
        return NEW_ACCOUNT_WORK * len(self.created)

    def scope(self, *accounts):
        require(not self.grant or self.grant.permits(self.sender, *accounts), "recipient scope")

    def spend(self, asset, n):
        self.debits[asset] = self.debits.get(asset, 0)+n

    def check(self, before, h, reserve):
        book, who = self.book, self.sender
        for key, raw in book.values.items():
            if key[0] in (2, 4, 5, 6, 9, 10, 11, 18) and key not in before.values and raw[2:34] == who:
                self.spend(Z, int.from_bytes(raw[50:66], "little"))
        require(self.debits.get(Z, 0) <= self.opening, "gross funding")
        if self.grant:
            for asset, amount in self.debits.items():
                self.spent[asset] = self.spent.get(asset, 0)+amount
            self.grant.spend(h, self.spent, reserve)

    def pay(self, asset, amount, to=None, *, source=False, voluntary=False):
        require(amount > 0)
        book, who = self.book, self.sender
        if to is not None:
            self.scope(to)
            require(to in book.accounts or (voluntary and asset == Z and amount >= MIN_ACCOUNT_BALANCE))
            if to not in book.accounts and to not in self.created:
                self.created.append(to)
        if source:
            self.spend(asset, amount)
        if asset == Z:
            if source:
                book.debit(who, amount)
            if to is not None:
                book.credit(to, amount)
            return
        require(asset in book.assets and not book.assets[asset].unique)
        src = who+asset
        if source:
            require((2, src) in book.values)
            prior = int.from_bytes(book.values[2, src][-16:], "little")
            require(prior >= amount)
            if to == who:
                return
        if to is not None:
            dst = to+asset
            if (2, dst) in book.values:
                current = int.from_bytes(book.values[2, dst][-16:], "little")
                book.store(2, dst, u128(current+amount))
            else:
                book.store(2, dst, u128(amount), owner=who)
        if source:
            if amount == prior:
                book.remove(2, src)
            else:
                book.store(2, src, u128(prior-amount))

    def transfer(self, to, asset, n):
        book = self.book
        if asset in book.assets and book.assets[asset].unique:
            require(not self.grant and to in book.accounts)
            key = asset+u64(n)
            require((11, key) in book.values and book.values[11, key][66:98] == self.sender)
            book.store(11, key, to+book.values[11, key][-32:])
        else:
            self.pay(asset, n, to, source=True, voluntary=True)

    def open(self, action, r, key, h):
        asset, amount, to = r.take(32), r.uint(16), r.take(32)
        require(to in self.book.accounts)
        self.scope(to)
        tag, arbiter = action.tag, None
        if tag == 10:
            r.take(33)
        if tag == 13:
            arbiter = r.take(32)
            require(arbiter in self.book.accounts)
            self.scope(arbiter)
        dates = tuple(r.uint(8) for _ in range(3 if tag in (16, 19) else 1))
        if tag == 16:
            start, end, cliff = dates
            require(start <= cliff <= end and start < end)
        elif tag == 19:
            first, every, count = dates
            require(every and count and first+(count-1)*every < 2**64)
            amount *= count
            require(amount < 2**128)
        else:
            require(h < dates[0])
        self.pay(asset, amount, source=True)
        Holding(self.sender, action, asset, amount, to, dates, arbiter).save(self.book, key, True)

    def claim(self, tag, r, h):
        key = r.take(32)
        book, who = self.book, self.sender
        obj = book.holdings.get(key)
        require(obj and CLAIMS[tag] == OPEN[obj.action.tag])
        to, amount, refund = obj.to, obj.total, 0
        deadline = obj.dates[0]
        if tag == 11:
            preimage = r.option(lambda: r.blob(64))
            if obj.action.tag == 9:
                require(preimage is None and h >= deadline)
            else:
                require(preimage is not None and h < deadline)
                digest = H("htlc", preimage) if obj.action.fields[80] else sha256(preimage).digest()
                require(digest == obj.action.fields[81:113])
        elif tag == 12:
            require(obj.action.tag == 10 and h >= deadline)
            to = obj.creator
        elif tag == 14:
            require(h < deadline and who in (obj.creator, obj.arbiter))
        elif tag == 15:
            require(h >= deadline or who in (obj.to, obj.arbiter))
            to = obj.creator
        else:
            start, second, last = obj.dates
            if tag in (17, 18):
                accrued = 0 if h < last else obj.total*(min(h, second)-start)//(second-start)
            else:
                due = 0 if h < start else min(last, 1+(h-start)//second)
                accrued = (obj.total//last)*due
            amount = accrued-obj.paid
            if tag in (17, 20):
                require(who == to and amount > 0)
                if accrued < obj.total:
                    self.pay(obj.asset, amount, to)
                    replace(obj, paid=accrued).save(book, key)
                    return
            else:
                require(who == obj.creator)
                refund = obj.total-accrued
        if amount:
            self.pay(obj.asset, amount, to)
        if refund:
            self.pay(obj.asset, refund, obj.creator)
        del book.holdings[key]
        book.remove(CLAIMS[tag], key)

    def name(self, tag, r, h):
        name = r.string(63)
        require(re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", name))
        book, sender = self.book, self.sender
        key = H("name", string(name))
        old = book.values.get((9, key))
        if old:
            require(old[66:-72] == string(name))
            owner, target = old[-72:-40], old[-40:-8]
            expiry = int.from_bytes(old[-8:], "little")
        if tag == 28:
            require(not old or h >= expiry+GRACE)
            owner, target, expiry = sender, sender, h
        else:
            require(old and owner == sender and h < expiry+(GRACE if tag == 29 else 0))
        burn = 0
        if tag in (28, 29):
            years = r.uint(1)
            expiry = max(expiry, h)+years*YEAR
            require(1 <= years <= 10 and expiry <= h+10*YEAR and expiry+GRACE < 2**64)
            burn = years*10**(12-min(6, len(name)))
            book.debit(sender, burn)
        else:
            dest = r.take(32)
            require(dest in book.accounts)
            if tag == 30:
                owner = dest
            else:
                target = dest
        body = string(name)+owner+target+u64(expiry)
        if old and tag == 28:
            rate = book.deposit_rate()
            require(book.spendable(sender) >= rate*(98+len(body)))
            book.remove(9, key)
        book.store(9, key, body, owner=sender if tag == 28 else None)
        return burn

    def issue(self, tag, r, new_id):
        book = self.book
        if tag == 32:
            unique = r.boolean()
            if not unique:
                require(r.uint(1) <= 18)
            cap = r.option(lambda: r.uint(8 if unique else 16))
            kind = r.data[:r.pos]
            authority = r.option(lambda: r.take(32))
            require(authority is None or authority in book.accounts)
            Asset(kind, unique, cap, authority, r.take(32)).save(book, new_id(10), self.sender)
            return
        key = r.take(32)
        require(key in book.assets)
        asset = book.assets[key]
        if tag in (33, 35):
            require(asset.authority == self.sender)
        if tag == 35:
            authority = r.option(lambda: r.take(32))
            require(authority is None or authority in book.accounts)
            replace(asset, authority=authority).save(book, key)
            return
        to = r.take(32) if tag == 33 else None
        n = r.uint(16)
        require(n > 0 and (to is None or to in book.accounts))
        metadata = r.option(lambda: r.take(32)) if tag == 33 else None
        issued = asset.issued
        if asset.unique:
            item = key+u64(n)
            if tag == 33:
                require(metadata is not None and n == issued+1 and (asset.cap is None or n <= asset.cap))
                book.store(11, item, to+metadata, owner=self.sender)
                issued = n
            else:
                require((11, item) in book.values and book.values[11, item][66:98] == self.sender)
                book.remove(11, item)
            n = 1
        else:
            require(metadata is None)
            self.pay(key, n, to, source=tag == 34)
        outstanding = asset.outstanding+(n if tag == 33 else -n)
        require(asset.unique or asset.cap is None or outstanding <= asset.cap)
        replace(asset, outstanding=outstanding, issued=issued).save(book, key)

    def apply(self, action, h, new_id):
        tag, r = action.tag, Reader(action.fields)
        burn = 0
        if tag == 0:
            self.transfer(r.take(32), r.take(32), r.uint(16))
        elif tag in OPEN:
            self.open(action, r, new_id(OPEN[tag]), h)
        elif tag in CLAIMS:
            self.claim(tag, r, h)
        elif 28 <= tag <= 31:
            burn = self.name(tag, r, h)
        else:
            self.issue(tag, r, new_id)
        r.finish()
        return burn
