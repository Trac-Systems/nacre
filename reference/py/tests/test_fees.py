"""07 Fees and 08 §§2.2-2.3 vectors, the same values the Rust fee tests assert."""
import unittest

from reference.py.nacre_ref.fees import (DEPOSIT_WORK, MIN_ACCOUNT_BALANCE, NEW_ACCOUNT_WORK, WORK_DIVISOR, base_fee,
                            ceil_div, deposit_rate, fee_rate, reserve)
from reference.py.nacre_ref.parameters import defaults
from reference.py.nacre_ref.rewards import next_rate

BASE_MAX = 1_000_000_000_000


class FeeArithmetic(unittest.TestCase):
    def test_one_ceiling_per_bill_from_limit_actual_and_tip(self):
        held, charged = reserve(1, 400_000, 11), base_fee(1, 346_128) + 11
        self.assertEqual((held, charged, held - charged), (12, 12, 0))
        self.assertEqual((reserve(3, 400_000, 11), base_fee(3, 346_128) + 11), (13, 13))

    def test_ceiling_edges_round_only_a_remainder(self):
        for base, work, fee in ((1, 1, 1), (1, 1_000_000, 1), (1, 1_000_001, 2), (2, 500_000, 1),
                                (2, 500_001, 2), (0, 5, 0), (1_000_000, 7, 7),
                                (BASE_MAX, 16_777_216, 16_777_216_000_000)):
            self.assertEqual(base_fee(base, work), fee)
        self.assertEqual(ceil_div(2**128 - 1, 2), (2**128 - 1) // 2 + 1)
        self.assertEqual(base_fee(BASE_MAX, 2**64 - 1), ceil_div(BASE_MAX * (2**64 - 1), WORK_DIVISOR))
        with self.assertRaises(ValueError):
            base_fee(2**128 - 1, 2)

    def test_receipt_fee_maps_back_to_its_smallest_rate(self):
        for fee, work, rate in ((1, 346_128, 1), (2, 346_128, 3), (2, 1_000_000, 2), (2, 2_000_000, 1),
                                (3, 2_000_000, None), (4, 2_000_000, 2), (0, 5, None), (1, 0, None)):
            self.assertEqual(fee_rate(fee, work), rate)

    def test_deposit_rate_is_one_write_per_byte_with_a_one_unit_minimum(self):
        for base, rate in ((1, 1), (15_625, 1), (15_626, 2), (31_250, 2), (BASE_MAX, 64_000_000)):
            self.assertEqual(deposit_rate(base), rate)

    def test_adjustment_moves_the_million_work_rate_as_before(self):
        for base, units, rate in ((1, 8_388_608, 1), (1, 16_777_216, 2), (1, 0, 1), (800, 16_777_216, 900),
                                  (800, 0, 700), (BASE_MAX, 16_777_216, BASE_MAX)):
            self.assertEqual(next_rate(base, units), rate)
        rate = 1
        for _ in range(32):
            rate = next_rate(rate, 16_777_216)
        self.assertEqual(rate, 102)

    def test_parameter_rows_match_the_fee_constants(self):
        rows = defaults()
        for name in ("BaseInitial", "BaseMin", "BaseMax"):
            self.assertEqual(rows[7, name][3], "units-per-million-work")
        self.assertEqual(rows[8, "state_deposit_per_byte"], (DEPOSIT_WORK, DEPOSIT_WORK, DEPOSIT_WORK, "work-per-byte"))
        self.assertEqual(rows[8, "min_account_balance"],
                         (MIN_ACCOUNT_BALANCE, MIN_ACCOUNT_BALANCE, MIN_ACCOUNT_BALANCE, "units"))
        self.assertEqual(NEW_ACCOUNT_WORK, 1_000_000)


if __name__ == "__main__":
    unittest.main()
