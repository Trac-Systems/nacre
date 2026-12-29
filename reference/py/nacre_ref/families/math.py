"""Checked arithmetic and canonical rational results."""

from ..model import MAX_U128
from .api import CheckContext, Counter, InvalidRules, Job, StageCounters


I64_MIN = -(1 << 63)
I64_MAX = (1 << 63) - 1
_MAX_GCD_REMAINDERS = 256

# The input pair, the two Euclidean operands and one remainder.
RATIONAL_SCRATCH_CELLS = 5


def checked_integer(job: Job | CheckContext, value: int) -> int:
    """Check a local signed intermediate with an unsigned 128-bit magnitude."""
    if type(value) is not int or not -MAX_U128 <= value <= MAX_U128:
        raise InvalidRules("generated arithmetic magnitude")
    return value


def checked_i64(value: int) -> int:
    """Check a local value before using it as a signed serialized field."""
    if type(value) is not int or not I64_MIN <= value <= I64_MAX:
        raise InvalidRules("generated signed field width")
    return value


def _gcd(job: Job | CheckContext, left: int, right: int, counters: StageCounters) -> int:
    remainders = 0
    while right:
        if remainders == _MAX_GCD_REMAINDERS:
            raise InvalidRules("generated gcd remainder bound")
        counters.add(Counter.SCALAR_VISITS)
        left, right = right, checked_integer(job, left % right)
        remainders += 1
    return left


def reduce_rational(
    job: Job | CheckContext, numerator: int, denominator: int, counters: StageCounters, *, live_cells: int = 0,
) -> tuple[int, int]:
    """Reduce local intermediates to a canonical pair of signed i64 fields.

    Pass any additional live arithmetic cells in live_cells. The phase
    counter checks their sum with RATIONAL_SCRATCH_CELLS before reduction.
    """
    if counters.job is not job and (not isinstance(job, Job) or counters.job is not job.check_context):
        raise InvalidRules("generated reduction counters belong to a different job")
    checked_integer(job, numerator)
    checked_integer(job, denominator)
    if denominator == 0:
        raise InvalidRules("generated rational denominator is zero")

    if type(live_cells) is not int or live_cells < 0:
        raise InvalidRules("generated live arithmetic cells")
    if numerator == 0:
        counters.observe(Counter.ARITHMETIC_CELLS, live_cells)
        return (0, 1)
    counters.observe(Counter.ARITHMETIC_CELLS, live_cells + RATIONAL_SCRATCH_CELLS)
    divisor = _gcd(
        job, checked_integer(job, abs(numerator)), checked_integer(job, abs(denominator)), counters,
    )
    numerator = checked_integer(job, numerator // divisor)
    denominator = checked_integer(job, denominator // divisor)
    if denominator < 0:
        numerator = checked_integer(job, -numerator)
        denominator = checked_integer(job, -denominator)
    return checked_i64(numerator), checked_i64(denominator)


def round_even(job: Job | CheckContext, numerator: int, denominator: int) -> int:
    """Round a checked ratio to the nearest integer, using even ties."""
    checked_integer(job, numerator)
    checked_integer(job, denominator)
    if denominator <= 0:
        raise InvalidRules("generated rounding denominator must be positive")

    magnitude = checked_integer(job, abs(numerator))
    quotient, remainder = divmod(magnitude, denominator)
    checked_integer(job, quotient)
    checked_integer(job, remainder)
    complement = checked_integer(job, denominator - remainder)
    if remainder > complement or (remainder == complement and quotient & 1):
        quotient = checked_integer(job, quotient + 1)
    return checked_integer(job, -quotient) if numerator < 0 else quotient
