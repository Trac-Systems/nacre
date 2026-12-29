"""Arithmetic and resource bounds for generated exam helpers."""

from unittest import TestCase
from unittest.mock import patch

from . import math
from .api import BuildCounters, Counter, InvalidRules, StageCounters
from .test_api import make_job


_MAX_MAGNITUDE = (1 << 128) - 1
_MIN_FIELD = -(1 << 63)
_MAX_FIELD = (1 << 63) - 1


def _fibonacci_pair(index):
    """Return F(index-1), F(index), with F(1) = F(2) = 1."""
    left, right = 0, 1
    for _ in range(index - 1):
        left, right = right, left + right
    return left, right


class ArithmeticTests(TestCase):
    def setUp(self):
        self.job = make_job(5)
        self.counters = StageCounters(self.job)

    def test_reduction_rejects_mismatched_counters_before_observation(self):
        live = 65_532
        with self.assertRaisesRegex(InvalidRules, "arithmetic_cells"):
            math.reduce_rational(self.job, -6, 8, self.counters, live_cells=live)

        for other in (make_job(3), make_job(5)):
            for counter_type in (StageCounters, BuildCounters):
                with self.subTest(family=other.key.family, counter=counter_type):
                    counters = counter_type(other)
                    before = counters.snapshot()
                    with self.assertRaisesRegex(InvalidRules, "different job"):
                        math.reduce_rational(self.job, -6, 8, counters, live_cells=live)
                    self.assertEqual(counters.snapshot(), before)

        self.assertEqual(math.reduce_rational(self.job.check_context, -6, 8, self.counters), (-3, 4))
        self.assertEqual(math.reduce_rational(self.job, -6, 8, BuildCounters(self.job)), (-3, 4))

    def test_signed_u128_magnitude_boundaries(self):
        for sign in (-1, 1):
            for magnitude in (0, _MAX_MAGNITUDE - 1, _MAX_MAGNITUDE):
                with self.subTest(sign=sign, magnitude=magnitude):
                    value = sign * magnitude
                    self.assertEqual(math.checked_integer(self.job, value), value)
                    self.assertEqual(math.round_even(self.job, value, 1), value)
            with self.assertRaisesRegex(InvalidRules, "magnitude"):
                math.checked_integer(self.job, sign * (_MAX_MAGNITUDE + 1))

    def test_rational_sign_reduction_and_zero(self):
        cases = (
            (12, 18, (2, 3)),
            (-12, 18, (-2, 3)),
            (12, -18, (-2, 3)),
            (-12, -18, (2, 3)),
            (0, -_MAX_MAGNITUDE, (0, 1)),
            (_MAX_MAGNITUDE, _MAX_MAGNITUDE, (1, 1)),
            (-_MAX_MAGNITUDE, _MAX_MAGNITUDE, (-1, 1)),
            (3, 6, (1, 2)),
            (-9, 12, (-3, 4)),
            (10, 18, (5, 9)),
        )
        for numerator, denominator, expected in cases:
            with self.subTest(numerator=numerator, denominator=denominator):
                self.assertEqual(
                    math.reduce_rational(self.job, numerator, denominator, self.counters), expected,
                )
        self.assertEqual(self.counters.snapshot()[Counter.ARITHMETIC_CELLS], 5)

    def test_reduced_rational_i64_field_boundaries(self):
        for numerator in (_MIN_FIELD, _MIN_FIELD + 1, _MAX_FIELD - 1, _MAX_FIELD):
            with self.subTest(numerator=numerator):
                self.assertEqual(
                    math.reduce_rational(self.job, 2 * numerator, 2, self.counters),
                    (numerator, 1),
                )
        for denominator in (_MAX_FIELD - 1, _MAX_FIELD):
            with self.subTest(denominator=denominator):
                self.assertEqual(
                    math.reduce_rational(self.job, 2, 2 * denominator, self.counters),
                    (1, denominator),
                )
        for numerator, denominator in (
            (_MIN_FIELD - 1, 1), (_MAX_FIELD + 1, 1), (1, _MAX_FIELD + 1),
            (_MIN_FIELD, -1), (1, _MIN_FIELD),
        ):
            with self.subTest(numerator=numerator, denominator=denominator):
                with self.assertRaisesRegex(InvalidRules, "field width"):
                    math.reduce_rational(self.job, numerator, denominator, self.counters)

    def test_nearest_even_both_signs_and_both_tie_parities(self):
        cases = (
            (0, 7, 0), (1, 2, 0), (3, 2, 2), (5, 2, 2), (7, 2, 4),
            (24, 10, 2), (26, 10, 3), (29, 10, 3), (30, 10, 3),
            (_MAX_MAGNITUDE - 1, _MAX_MAGNITUDE - 1, 1),
            (_MAX_MAGNITUDE // 2, _MAX_MAGNITUDE, 0),
            (_MAX_MAGNITUDE // 2 + 1, _MAX_MAGNITUDE, 1),
            (_MAX_MAGNITUDE - 1, _MAX_MAGNITUDE, 1),
            (_MAX_MAGNITUDE, _MAX_MAGNITUDE, 1),
        )
        for sign in (-1, 1):
            for numerator, denominator, expected in cases:
                with self.subTest(sign=sign, numerator=numerator, denominator=denominator):
                    self.assertEqual(
                        math.round_even(self.job, sign * numerator, denominator), sign * expected,
                    )

    def test_invalid_operands_fail_before_charging(self):
        for value in (True, 1.0, "1", None, _MAX_MAGNITUDE + 1, -_MAX_MAGNITUDE - 1):
            with self.subTest(value=value):
                with self.assertRaisesRegex(InvalidRules, "magnitude"):
                    math.checked_integer(self.job, value)
                for numerator, denominator in ((value, 1), (1, value)):
                    with self.assertRaisesRegex(InvalidRules, "magnitude"):
                        math.reduce_rational(self.job, numerator, denominator, self.counters)
                    with self.assertRaisesRegex(InvalidRules, "magnitude"):
                        math.round_even(self.job, numerator, denominator)
        with self.assertRaisesRegex(InvalidRules, "denominator"):
            math.reduce_rational(self.job, 0, 0, self.counters)
        for denominator in (0, -1):
            with self.assertRaisesRegex(InvalidRules, "denominator"):
                math.round_even(self.job, 0, denominator)
        self.assertEqual(self.counters.snapshot(), dict.fromkeys(Counter, 0))

    def test_rounding_checks_division_intermediates_and_increment(self):
        for quotient, remainder in ((_MAX_MAGNITUDE + 1, 0),
                                    (0, _MAX_MAGNITUDE + 1),
                                    (_MAX_MAGNITUDE, 2)):
            with self.subTest(quotient=quotient, remainder=remainder):
                with patch.object(math, "divmod", create=True, return_value=(quotient, remainder)):
                    with self.assertRaisesRegex(InvalidRules, "magnitude"):
                        math.round_even(self.job, 5, 3)


class ResourceTests(TestCase):
    def setUp(self):
        self.job = make_job(5, level=7)

    def test_gcd_remainder_boundaries(self):
        # Feed the private loop wide Fibonacci pairs to reach its guard.
        # Checked u128 operands cannot reach 255 remainders.
        for remainders in (255, 256, 257):
            with self.subTest(remainders=remainders):
                left, right = _fibonacci_pair(remainders + 1)
                counters = StageCounters(self.job)
                with patch.object(math, "MAX_U128", right):
                    if remainders == 257:
                        with self.assertRaisesRegex(InvalidRules, "gcd remainder bound"):
                            math._gcd(self.job, left, right, counters)
                    else:
                        self.assertEqual(math._gcd(self.job, left, right, counters), 1)
                self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS], min(remainders, 256))

    def test_longest_reductions_within_operand_and_field_bounds(self):
        counters = StageCounters(self.job)
        numerator, denominator = _fibonacci_pair(92)
        self.assertEqual(
            math.reduce_rational(self.job, numerator, denominator, counters), (numerator, denominator),
        )
        self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS], 91)

        counters = StageCounters(self.job)
        with self.assertRaisesRegex(InvalidRules, "field width"):
            math.reduce_rational(self.job, *_fibonacci_pair(186), counters)
        self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS], 185)
        self.assertEqual(counters.snapshot()[Counter.ARITHMETIC_CELLS], 5)

    def test_phase_visit_boundaries_and_partial_failure(self):
        build, check = StageCounters(self.job), StageCounters(self.job)
        limit = self.job.reservations.scalar_visits
        build.add(Counter.SCALAR_VISITS, limit - 2)
        for expected in (limit - 1, limit):
            self.assertEqual(math.reduce_rational(self.job, 1, 1, build), (1, 1))
            self.assertEqual(build.snapshot()[Counter.SCALAR_VISITS], expected)
        with self.assertRaisesRegex(InvalidRules, "scalar_visits"):
            math.reduce_rational(self.job, 1, 1, build)
        self.assertEqual(build.snapshot()[Counter.SCALAR_VISITS], limit)
        self.assertEqual(check.snapshot(), dict.fromkeys(Counter, 0))

        check.add(Counter.SCALAR_VISITS, limit - 1)
        with self.assertRaisesRegex(InvalidRules, "scalar_visits"):
            math.reduce_rational(self.job, 3, 2, check)
        self.assertEqual(check.snapshot()[Counter.SCALAR_VISITS], limit)

    def test_phase_scratch_boundaries(self):
        limit = self.job.reservations.arithmetic_cells
        counters = StageCounters(self.job)
        for count in (limit - 1, limit):
            with self.subTest(count=count), patch.object(math, "RATIONAL_SCRATCH_CELLS", count):
                self.assertEqual(math.reduce_rational(self.job, 1, 1, counters), (1, 1))
                self.assertEqual(counters.snapshot()[Counter.ARITHMETIC_CELLS], count)
        with patch.object(math, "RATIONAL_SCRATCH_CELLS", limit + 1):
            with self.assertRaisesRegex(InvalidRules, "arithmetic_cells"):
                math.reduce_rational(self.job, 1, 1, counters)
        self.assertEqual(counters.snapshot()[Counter.ARITHMETIC_CELLS], limit)
        self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS], 2)
        self.assertEqual(math.reduce_rational(self.job, 1, 1, counters), (1, 1))
        self.assertEqual(counters.snapshot()[Counter.ARITHMETIC_CELLS], limit)

    def test_reduction_reserves_simultaneous_arithmetic_cells(self):
        limit = self.job.reservations.arithmetic_cells
        temporary = math.RATIONAL_SCRATCH_CELLS
        for total in (limit - 1, limit, limit + 1):
            with self.subTest(total=total):
                counters = StageCounters(self.job)
                live = total - temporary
                counters.observe(Counter.ARITHMETIC_CELLS, live)
                if total <= limit:
                    self.assertEqual(
                        math.reduce_rational(self.job, -6, 8, counters, live_cells=live), (-3, 4),
                    )
                    self.assertEqual(counters.snapshot()[Counter.ARITHMETIC_CELLS], total)
                    self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS], 3)
                else:
                    with self.assertRaisesRegex(InvalidRules, "arithmetic_cells"):
                        math.reduce_rational(self.job, -6, 8, counters, live_cells=live)
                    self.assertEqual(counters.snapshot()[Counter.ARITHMETIC_CELLS], live)
                    self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS], 0)
