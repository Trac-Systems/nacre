"""Exact 08 §2.1 leaf validation for a typed 12 balance proof request."""
from dataclasses import dataclass
from .nbe import H, Reader, V1, V2, Z, option, require, seq, u8, u32, u64, u128

# Subject widths exclude the one-byte space discriminator.
SUBJECT_BYTES = {1: 32, 2: 64, 3: 36, 4: 32, 5: 32, 6: 32, 7: 32, 8: 32,
                 9: 32, 10: 32, 11: 40, 12: 32, 15: 32, 16: 32, 17: 40, 18: 32,
                 21: 41, 22: 32, 23: 8, 24: 32, 26: 32,
                 27: 33, 28: 32, 29: 32, 30: 32, 31: 32, 32: 8, 33: 32,
                 34: 98, 35: 32, 36: 64, 37: 32, 38: 32, 39: 16}
STORED = (2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 15, 16, 18)
MAX_HEIGHT = (1 << 64) - 1
BOUNTY_TAG_BYTES = 176
BOUNTY_GAIN_BYTES = 8
SESSION_ACTIONS = sum(1 << tag for tag in
                      (0, 1, 9, 10, 11, 12, 13, 16, 17, 19, 20, 22, 23, 24, 36, 37, 39, 48, 49))
TRAINING_PLEDGE = 1 << 47
SAFETY_SESSION_ACTIONS = SESSION_ACTIONS | TRAINING_PLEDGE


def check_subject(space, subject):
    require(space in SUBJECT_BYTES and len(subject) == SUBJECT_BYTES[space], "typed ledger key")
    if space == 21:
        require(subject[8] in (15, 17, 20, 26, 27, 29, 30), "due subject space")
    elif space == 27:
        require(subject[-1] in (0, 1), "vesting kind")
    elif space in (28, 35, 38):
        require(subject == Z, "singleton key")


def _account(r):
    from .crypto import _rule_paths, read_rule

    def rule():
        _rule_paths(read_rule(r))

    def pending():
        rule()
        r.take(8)

    r.option(rule)
    r.take(16 + 16 + 16 * 8 + 4 + 8)
    require(r.uint(1) <= 16, "account session count")
    r.option(pending)
    r.take(3 * 16)


def _session(r):
    from .crypto import read_key

    r.take(8)  # Account epoch.
    read_key(r)
    r.option(lambda: read_key(r))
    require(r.uint(8) > 0, "session expiry")
    limits = r.items(lambda: (r.take(32), r.uint(16)), 8, 48)
    assets = [asset for asset, _ in limits]
    require(assets == sorted(set(assets)) and all(limit > 0 for _, limit in limits), "session limits")
    r.option(lambda: r.items(lambda: r.take(32), 64, 32, ordered_set=True))
    require(r.uint(8) & ~SAFETY_SESSION_ACTIONS == 0 and r.uint(2) < 16, "session scope")
    r.count(0)  # No contract-call selectors in the enabled catalog.
    require(r.count(8, 144 * 24) == len(limits), "session ring count")
    for _, limit in limits:
        for i in range(144):
            height, amount = r.uint(8), r.uint(16)
            require((height % 144 == i and amount <= limit) if amount else height == 0,
                    "session ring slot")


def _bounty(r):
    creator = r.take(32)
    amount = r.uint(16)
    r.take(32)
    work, minimum, until, deadline = r.uint(16), r.uint(8), r.uint(8), r.uint(8)
    require(amount > 0 and work > 0 and minimum > 0 and until < deadline, "bounty terms")

    def tag():
        height, position = r.uint(8), r.uint(8)
        r.take(5 * 32)
        require(0 < height <= until, "bounty tag height")
        return height, position

    # The envelope prepays both tag and gain slots, including the list counts.
    declared_bytes = r.pos + 3 + 2 * (BOUNTY_TAG_BYTES + BOUNTY_GAIN_BYTES)
    tags = r.items(tag, 2, BOUNTY_TAG_BYTES)
    require(tags == sorted(set(tags)), "bounty tag order")
    revealed = r.boolean()
    gains = r.items(lambda: r.take(BOUNTY_GAIN_BYTES), 2, BOUNTY_GAIN_BYTES)
    require(len(gains) == (len(tags) if revealed else 0), "bounty gains")
    return creator, declared_bytes


def _deferred(r, space, depositor):
    require(r.take(32) == depositor, "principal depositor")
    kind = r.tag((9, 10)) if space == 4 else None
    r.take(32)  # Principal asset.
    amount = r.uint(16)
    r.take(32)  # Principal recipient.
    if space == 4:
        if kind == 10:
            r.boolean()
            r.take(32)
        r.take(8)
        require(amount > 0, "lock amount")
    elif space == 5:
        r.take(32 + 8)
        require(amount > 0, "escrow amount")
    elif space == 6:
        start, end, cliff, paid = r.uint(8), r.uint(8), r.uint(8), r.uint(16)
        require(start <= cliff <= end and start < end and paid < amount, "stream terms")
    else:
        first, every, count, paid = r.uint(8), r.uint(8), r.uint(8), r.uint(16)
        require(every > 0 and count > 0 and first + (count - 1) * every <= MAX_HEIGHT
                and paid < amount * count < 1 << 128, "schedule terms")


def _asset(r):
    kind = r.tag((0, 1))
    decimals = r.uint(1) if kind == 0 else None
    cap = r.option(lambda: r.uint(16 if kind == 0 else 8))
    r.option(lambda: r.take(32))
    r.take(32)
    outstanding, issued = r.uint(16), r.uint(8)
    if kind == 0:
        require(decimals <= 18 and issued == 0 and (cap is None or outstanding <= cap),
                "fungible supply")
    else:
        require(outstanding <= issued and (cap is None or issued <= cap), "unique supply")


def _hybrid_blob(r):
    key = r.blob(4096)
    require((key[:1], len(key)) in ((b"\0", 1985), (b"\1", 65)), "hybrid key shape")


def _due(r, subject):
    from .ledger import state_key
    from .upgrade import PRINCIPAL

    height, space, key = subject[:8], subject[8], subject[9:]
    event, amount, recipient = r.uint(1), r.uint(16), r.take(32)
    if space == 17:
        require(event == 0 and amount > 0 and key == state_key(17, height + recipient), "credit event")
    elif space == 26:
        require(event == 1 and amount > 0 and key == state_key(26, recipient), "mining return")
    elif space == 20:
        require(event == 2 and amount == 0 and recipient == Z, "verdict expiry")
    elif space in (27, 29, 30):
        require(event == {27: 5, 29: 6, 30: 7}[space] and amount > 0 and height != u64(0),
                "safety due event")
    else:
        require(amount == PRINCIPAL and (event == 3 or (event == 4 and recipient == Z)), "proposal event")


def check_leaf(space, subject, value, *, safety=False):
    """Check the selected leaf grammar, field invariants, and exact consumption."""
    check_subject(space, subject)
    r = Reader(value, 2**20)
    r.version(V2 if space in (7, 22) else V1)
    if space in STORED:
        depositor, rate, deposit = r.take(32), r.uint(16), r.uint(16)
        write_len = 32 + len(value)
        require(rate > 0 and rate * write_len <= deposit, "storage deposit")

    if space == 1:
        _account(r)
    elif space == 2:
        require(subject[32:] != Z and r.uint(16) > 0, "asset balance")
    elif space == 3:
        _session(r)
        require(deposit == rate * write_len, "session deposit")
    elif space in (4, 5, 6, 18):
        _deferred(r, space, depositor)
    elif space == 7:
        creator, declared_bytes = _bounty(r)
        require(creator == depositor and deposit == rate * (32 + declared_bytes), "bounty deposit")
    elif space == 8:
        require(r.take(32) == depositor, "stake depositor")
        r.boolean()
        require(r.uint(16) > 0 and 1 <= r.uint(8) <= 52_560, "stake terms")
        r.option(lambda: r.take(8))
    elif space == 9:
        start = r.pos
        name = r.string(63)
        require(3 <= len(name) and name[0] != "-" and name[-1] != "-"
                and all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in name)
                and subject == H("name", value[start:r.pos]), "name key")
        r.take(64)
        require(r.uint(8) <= MAX_HEIGHT - 4_320, "name expiry")
    elif space == 10:
        require(subject != Z, "asset ID")
        _asset(r)
    elif space == 11:
        require(subject[:32] != Z and subject[32:] != u64(0), "unique item ID")
        r.take(64)
    elif space == 12:
        require(r.take(32) == depositor, "tab depositor")
        r.take(32)
        require(r.uint(16) > 0 and r.uint(8) <= MAX_HEIGHT - 144, "tab terms")
        _hybrid_blob(r)
    elif space == 15:
        from .upgrade import PRINCIPAL, Propose

        require(r.take(32) == depositor, "proposal depositor")
        require(H("proposal", Propose.read(r).proposal) == subject, "proposal key")
        require(r.uint(16) in (0, PRINCIPAL) and deposit == rate * write_len, "proposal funds")
    elif space == 16:
        require(r.take(32) == depositor == subject, "provider owner")
        r.take(32 + 1216)
        _hybrid_blob(r)
        r.take(8 + 32)
        r.tag((0, 1, 2))
        r.take(8)
    elif space == 17:
        require(r.uint(16) > 0, "credit amount")
    elif space == 21:
        _due(r, subject)
    elif space == 22:
        require(r.uint(8) > 0, "accepted commit height")
        r.take(8 + 32)
        require(r.uint(8) > 0 or safety, "accepted commit gain")
        r.option(lambda: r.take(32))
    elif space == 23:
        require(subject != u64(0), "block fact height")
        r.take(8 + 32)
    elif space == 24:
        require(r.uint(8) > 0, "bounty settlement height")
        r.boolean()
        payees = r.count(2, 48)
        r.take(payees * 48)
        require((r.uint(16) > 0) == (payees == 0), "bounty payout")
    elif space == 26:
        from .crypto import validate_rule
        from .grants import Grant

        grant = Grant.decode(subject, value)
        validate_rule(b"\0" + grant.key)
        return
    elif 27 <= space <= 39:
        read_safety_leaf(space, subject, value)
        return
    else:
        raise ValueError("unknown ledger space")
    r.finish()


@dataclass(frozen=True)
class Lot:
    author: bytes
    height: int
    origin: int
    principal: int
    unpaid: int
    next: int

    def encode(self):
        return (V1 + self.author + u64(self.height) + u64(self.origin)
                + u128(self.principal) + u128(self.unpaid) + u8(self.next))

    def schedule(self):
        from .rewards import parts

        schedule = parts(self.principal, self.origin)
        require(0 <= self.next < len(schedule), "vesting index")
        rest = schedule[self.next:]
        require(rest[0][1] > 0 and sum(amount for _, amount in rest) == self.unpaid, "vesting unpaid")
        return rest


@dataclass(frozen=True)
class Pledge:
    author: bytes
    height: int
    principal: int
    landed: bool

    @property
    def due(self):
        from .rewards import REVIEW_BLOCKS

        return self.height + 1 + self.landed * REVIEW_BLOCKS

    def encode(self):
        return V1 + self.author + u64(self.height) + u128(self.principal) + u8(self.landed)


@dataclass(frozen=True)
class Reservation:
    reporter: bytes
    target: object
    hidden: bytes
    posted: int
    principal: int

    @property
    def due(self):
        return self.posted + 33

    def encode(self):
        return (V1 + self.reporter + self.target.encode() + self.hidden + u64(self.posted)
                + u128(self.principal))


@dataclass(frozen=True)
class Order:
    kind: int
    commit: bytes
    recipient: bytes
    amount: int
    canceled: bool = False

    def encode(self):
        return V1 + u8(self.kind) + self.commit + self.recipient + u128(self.amount) + u8(self.canceled)


def read_safety_leaf(space, subject, value):
    from .rewards import VESTING_END

    check_subject(space, subject)
    r = Reader(value)
    r.version()
    height = lambda: r.uint(8)
    amount = lambda: r.uint(16)
    digest = lambda: r.take(32)
    if space == 27:
        result = Lot(digest(), height(), height(), amount(), amount(), r.uint(1))
        require(0 < result.height <= result.origin and (subject[-1] == 1 or result.height == result.origin),
                "vesting origin")
        result.schedule()
    elif space == 28:
        result = amount()
        require(result > 0, "empty safety fund")
    elif space == 29:
        result = Pledge(digest(), height(), amount(), r.boolean())
        require(0 < result.height <= MAX_HEIGHT - VESTING_END and result.principal > 0, "pledge")
    elif space == 30:
        from .safety import Target

        result = Reservation(digest(), Target.read(r), digest(), height(), amount())
        require(0 < result.target.height < result.posted and result.due <= MAX_HEIGHT and result.principal > 0,
                "reservation")
    elif space == 31:
        H, block, filing, f, reporter = height(), digest(), digest(), height(), digest()
        seized, direct, burn, topup = amount(), amount(), amount(), amount()
        require(0 < H < f and seized == direct + burn, "collection")
        result = (H, block, filing, f, reporter, seized, direct, burn, topup)
    elif space == 32:
        from .safety import Proof

        test, proof, filing, f, unsafe = digest(), r.blob(2560), digest(), height(), r.boolean()
        require(Proof.decode(proof).encode() == proof and f > 0, "roster proof")
        result = test, proof, filing, f, unsafe
    elif space == 33:
        result = r.uint(8)
    elif space == 34:
        result = r.uint(8)
        require(result > 0, "empty coverage")
    elif space == 35:
        count, cleared, opened = r.uint(8), r.uint(8), r.option(height)
        require(cleared <= count and (opened is None or opened > 0), "safety counter")
        result = count, cleared, opened
    elif space == 36:
        f, filing, reporter, H = height(), digest(), digest(), height()
        histories = tuple(tuple(r.items(lambda: r.uint(4), 64, 4)) for _ in range(2))
        require(0 < H < f and all(histories), "association")
        result = f, filing, reporter, H, *histories
    elif space == 37:
        episode, H, before, after, count = height(), height(), digest(), digest(), r.uint(8)
        quality, author, funded = int.from_bytes(r.take(8), "little", signed=True), digest(), r.option(height)
        require(0 < episode <= H and (funded is None or H <= funded <= MAX_HEIGHT - VESTING_END),
                "clearing payment")
        result = episode, H, before, after, count, quality, author, funded
    elif space == 38:
        result = amount(), amount()
        require(result[0] <= result[1], "safety queue")
    else:
        require(space == 39, "safety leaf space")
        result = Order(r.tag((0, 1)), digest(), digest(), amount(), r.boolean())
        require(result.amount > 0 and (not result.canceled or result.kind == 1), "safety order")
    r.finish()
    return result
