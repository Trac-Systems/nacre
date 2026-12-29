"""07. Exact schedule, apportionment, reservation and execution fees."""
from functools import cache
from dataclasses import dataclass
from .nbe import H, MAX_U64, V2, require, seq, u8, u64, u128
from .parameters import MONEY_BOUNDS, defaults, self_report_bound

PEAK, RAMP, EPOCH, YEAR = 5_000_000_000, 12960, 2016, 52560
BLOCK_PAY, PRODUCER_DIVISOR, MATURITY = 25_000_000, 8, 100
CHECKS = (1, RAMP, 14977, YEAR, 841537, 1051200, 5256000)
TABLE_ID = bytes.fromhex("69932cb070cb8ddf4b0138e7d831b7dcb4931f97e6451eff7691da60ec65873a")
TARGET = 8388608
REVIEW_BLOCKS = 2016
VESTING_STEP = 4383
VESTING_END = REVIEW_BLOCKS + 1 + 6 * VESTING_STEP
# The six founding money rows in table order, each bound to one value.
SAFETY_RANGES = MONEY_BOUNDS


def bp(amount, rate):
    require(0 <= amount < 2**128 and 0 <= rate <= 10000, "basis points")
    whole, remainder = divmod(amount, 10000)
    return whole * rate + remainder * rate // 10000


@dataclass(frozen=True)
class Terms:
    fund_bps: int
    finder_bps: int
    finder_minimum: int
    repair_payment: int
    author_pledge: int
    reporter_principal: int
    maturity: int = MATURITY
    block_pay: int = BLOCK_PAY
    finality: int = 0

    def __post_init__(self):
        values = (self.fund_bps, self.finder_bps, self.finder_minimum, self.repair_payment,
                  self.author_pledge, self.reporter_principal)
        require(all(type(value) is int and low <= value <= high
                    for value, (low, high) in zip(values, SAFETY_RANGES.values(), strict=True)),
                "safety terms")
        require(self_report_bound(dict(zip(SAFETY_RANGES, values, strict=True))), "pledge coverage")
        require(0 <= self.finality < REVIEW_BLOCKS and 0 < self.maturity <= MAX_U64
                and self.block_pay == BLOCK_PAY, "settlement terms")

    @classmethod
    def from_settings(cls, settings, *, finality):
        selected = [(name, row) for (_, name), row in settings.items() if name in SAFETY_RANGES]
        rows = dict(selected)
        require(rows.keys() == SAFETY_RANGES.keys(), "missing safety terms")
        require(len(selected) == len(rows), "duplicate safety term")
        for value, low, high, *_ in rows.values():
            require(value == low == high, "unbound safety term")
        return cls(*(rows[name][0] for name in SAFETY_RANGES),
                   maturity=settings[7, "Maturity"][0], block_pay=settings[7, "BlockPay"][0], finality=finality)


def split(R, tips, gains, terms):
    gains = tuple(gains)
    producer, pool, _ = block_awards(R, tips)
    d = bp(R, terms.fund_bps)
    require(gains or R == 0, "missing improvement gains")
    return producer, d, apportion(pool - d, gains)["pay"] if gains else []


def parts(p, O):
    require(0 <= p < 2**128 and 0 < O <= MAX_U64 - VESTING_END, "vesting headroom")
    q = p // 4
    z = p - q
    a = z // 6
    return [(O + REVIEW_BLOCKS + 1 + i * VESTING_STEP, value)
            for i, value in enumerate((q, a, a, a, a, a, z - 5 * a))]


@cache
def rates():
    limit = PEAK**625
    result = []
    for e in range(3358):
        bound = limit >> (6 * e)
        # 625 epochs shift the integer root by exactly six bits, including floors.
        if e >= 625:
            x = result[e - 625] >> 6
        else:
            lo, hi = 0, PEAK + 1
            while hi - lo > 1:
                mid = (lo + hi) // 2
                if mid**625 <= bound:
                    lo = mid
                else:
                    hi = mid
            x = lo
        require(x**625 <= bound < (x + 1)**625, "decay bound")
        result.append(x)
    require(result[-2:] == [1, 0])
    return tuple(result)


def reward(ordinal, supply, opening=0, tail=False):
    require(0 <= ordinal < 2**64 and 0 <= supply < 2**128 and 0 <= opening < 2**128 and tail in (0, 1))
    if ordinal == 0:
        return 0, opening, bool(tail)
    if ordinal <= RAMP:
        return PEAK * ordinal // RAMP, 0, False
    e, offset = divmod(ordinal - RAMP - 1, EPOCH)
    decay = rates()[min(3357, e)]
    if not offset:
        opening = supply
    floor = opening // (100 * YEAR)
    tail = bool(tail) or (not offset and decay < floor)
    return floor if tail else decay, opening, tail


def history(heights):
    """07 check path, with an improvement every twelve blocks and no burns."""
    h = supply = opening = 0
    tail = False
    for target in sorted(heights):
        require(h < target <= (2**64 - 1) // 12)
        while h < target:
            parent = closing_supply(supply, 0, 11 * BLOCK_PAY)
            rate, opening, tail = reward(h + 1, parent, opening, tail)
            count = 1 if h < RAMP else min(target - h, EPOCH - (h - RAMP) % EPOCH)
            supply = closing_supply(supply, 0, count * (12 * BLOCK_PAY + rate))
            h += count
        yield h, rate, supply


@cache
def table():
    constants = b"".join(map(u64, (RAMP, 210000, EPOCH, YEAR, 1, 100)))
    checks = seq(u64(h) + u128(r) + u128(s) for h, r, s in history(CHECKS))
    raw = (V2 + u8(2) + u128(10**8) + u128(PEAK) + constants + u128(BLOCK_PAY) + u64(PRODUCER_DIVISOR)
           + seq(map(u128, rates())) + checks)
    require(len(raw) == 54118 and H("reward-table", raw) == TABLE_ID, "reward table")
    return raw


def block_awards(gross, tips):
    """Return the producer award, the author pool, and the total newly minted amount."""
    require(0 <= gross < 2**128 and 0 <= tips < 2**128)
    cut = gross // PRODUCER_DIVISOR
    producer, mint = BLOCK_PAY + cut + tips, BLOCK_PAY + gross
    require(producer < 2**128 and mint < 2**128, "award overflow")
    return producer, gross - cut, mint


def apportion(amount, gains):
    total = sum(gains)
    require(len(gains) > 0 and min(gains) > 0 and total < 2**64 and 0 <= amount < 2**128)
    q, r = divmod(amount, total)
    floors = [q * g + r * g // total for g in gains]
    rem = [r * g % total for g in gains]
    extra = amount - sum(floors)
    require(0 <= extra < len(gains))
    recipients = sorted(range(len(gains)), key=lambda i:(-rem[i], i))[:extra]
    pay = [x + (i in recipients) for i, x in enumerate(floors)]
    require(sum(pay) == amount)
    return dict(total_gain=total, q=q, r=r, floors=floors, remainders=rem, extra=extra, pay=pay)


def commitment_fee(height, trial, uses, structural=False, *, settings=None):
    from .admission import AdmissionRules, registration_price

    require(0 < height < 2**64 and 0 <= trial < 2**64)
    settings = settings or defaults()
    maturity, free, base, use, structure = (
        settings[7, key][0] for key in ("Maturity", "FreeTrial", "CommitBase", "CommitUse", "CommitStructure"))
    terms = AdmissionRules(maturity=maturity, free_trial=free, commit_base=base,
                           commit_use=use, commit_structure=structure)
    return registration_price(height, trial, uses, structural, terms)


def forfeiture(amount, settings=None):
    """Reporter transfer and net destruction, including the unbonded case."""
    require(0 <= amount < 2**128)
    settings = settings or defaults()
    a, d = settings[7, "ReporterNumerator"][0], settings[7, "ReporterDenominator"][0]
    q, remainder = divmod(amount, d)
    share = q * a + remainder * a // d
    return share, amount - share


def next_rate(base, units, settings=None):
    settings = settings or defaults()
    low, high, target, limit, adjustment = (
        settings[7, name][0] for name in ("BaseMin", "BaseMax", "FeeTarget", "FeeLimit", "Adjustment"))
    require(low <= base <= high and 0 <= units <= limit)
    if units == target:
        return base
    change = max(1, base * abs(units - target) // (adjustment * target))
    return min(high, base + change) if units > target else max(low, base - change)


def issuance(improvements, carrying, supply, opening=0, tail=False):
    """Gross improvement reward and epoch state. Use supply before this block's effects."""
    require(0 <= improvements < 2**64 and carrying in (0, 1))
    if carrying:
        return reward(improvements + 1, supply, opening, tail)
    require(0 <= supply < 2**128 and 0 <= opening < 2**128 and tail in (0, 1))
    return 0, opening, bool(tail)


def closing_supply(prior, burned, mint):
    require(0 <= burned <= prior < 2**128 and 0 <= mint < 2**128)
    result = prior - burned + mint
    require(result < 2**128, "supply overflow")
    return result
