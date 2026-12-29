"""07 Fees and 08 §§2.2-2.3: the base rate is in units per million work, one ceiling per bill."""
from .nbe import require

WORK_DIVISOR = 1_000_000
DEPOSIT_WORK = 64
NEW_ACCOUNT_WORK = 1_000_000
MIN_ACCOUNT_BALANCE = 2


def ceil_div(x, d):
    """ceil(x / d) from the quotient and remainder, for x >= 0 and d > 0."""
    q, r = divmod(x, d)
    return q + (r != 0)


def base_fee(base, work):
    """base(x) = ceil(B x work / 1000000), with the u128 product checked."""
    require(0 <= base and 0 <= work < 2**64 and base * work < 2**128, "base fee overflow")
    return ceil_div(base * work, WORK_DIVISOR)


def reserve(base, limit, tip):
    """base(unit_limit) + tip."""
    total = base_fee(base, limit) + tip
    require(0 <= tip and total < 2**128, "fee reserve overflow")
    return total


def deposit_rate(base):
    """First-use deposit per byte, max(1, ceil(64 x B / 1000000))."""
    require(0 <= base and base * DEPOSIT_WORK < 2**128, "deposit rate overflow")
    return max(1, ceil_div(base * DEPOSIT_WORK, WORK_DIVISOR))


def fee_rate(fee, work):
    """The smallest rate B >= 1 whose base charge for work is exactly fee, else None."""
    if fee <= 0 or work <= 0:
        return None
    rate = (fee - 1) * WORK_DIVISOR // work + 1
    return rate if base_fee(rate, work) == fee else None
