"""Exact controls for the founding money measurements."""
import csv
import json
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from reference.py.nacre_ref import ledger, parameters, rewards, transactions as tx
from reference.py.nacre_ref.ledger_leaf import Order
from reference.py.nacre_ref.nbe import V1, Z, option, u8, u64, u128
from reference.py.tests import test_safety_money as money


class FixedControls(TestCase):
    @classmethod
    def setUpClass(cls):
        money.MoneyVectors.setUpClass()
        cls.claim = money.MoneyVectors()

    def test_bootstrap_without_premine(self):
        book = ledger.Ledger(safety_terms=money.TERMS)
        for h in range(1, 142):
            book.begin(h, None)
            mint, _ = book.award_block(h, money.AUTHOR, 0, 0, [])
            self.assertEqual((mint, book.total), (25000000, h * 25000000))
            self.assertEqual(book.spendable(money.AUTHOR), max(0, h - 100) * 25000000)
        self.assertEqual(rewards.reward(1, 0)[0], 385802)
        self.assertEqual(rewards.reward(rewards.RAMP, 0)[0], 5000000000)

    def test_mixed_gains_and_wallet_identity(self):
        for gross, gains, tips, cut, fund, producer, shares in (
            (385802, [9600, 8000], 11, 48225, 3858, 25048236, [182029, 151690]),
            (385802, [9600], 0, 48225, 3858, 25048225, [333719]),
            (5000000000, [1], 0, 625000000, 50000000, 650000000, [4325000000]),
            (0, [], 11, 0, 0, 25000011, []),
        ):
            with self.subTest(gross=gross, gains=gains):
                self.assertEqual(rewards.split(gross, tips, gains, money.TERMS), (producer, fund, shares))
                self.assertEqual(rewards.block_awards(gross, tips), (producer, gross - cut, gross + 25000000))
                self.assertEqual(producer + sum(shares) + fund, gross + 25000000 + tips)
        self.assertEqual(rewards.apportion(5, [1, 1, 1])["pay"], [2, 2, 1])

        author = self.claim.reporter.account
        book = money.minted_book(author=author, producer=author)
        book.accounts[author] = replace(book.accounts[author], balance=50000000, auth=self.claim.reporter.rule)
        other = bytes([0x99]) * 32
        book._create_lot(other, 0, author, 200, 200, 1)
        self.assertEqual(book.roles(author), {17: 1, 27: 2, 29: 1, 30: 0, 39: 0})
        final, collection = self.claim._find(book, 2216, author=author)
        self.assertEqual(collection, (4333719, 1083429, 3250290, 0))
        self.assertEqual(final.values[17, u64(300) + author], V1 + u128(25048225))
        self.assertEqual(final.values[17, u64(2316) + author], V1 + u128(1083429))
        self.assertEqual(final._read_safety(27, other + u8(0)).unpaid, 1)
        self.assertEqual(final.roles(author), {17: 2, 27: 1, 29: 0, 30: 0, 39: 0})

    def test_vesting_at_each_boundary(self):
        dates = [2217, 6600, 10983, 15366, 19749, 24132, 28515]
        amounts = [83429, 41715, 41715, 41715, 41715, 41715, 41715]
        self.assertEqual(rewards.parts(333719, 200), list(zip(dates, amounts)))
        for amount, installments in ((333719, amounts), (1, [0] * 6 + [1])):
            book = money.minted_book(amount=amount)
            total = book.total
            for i, (h, part) in enumerate(zip(dates, installments, strict=True)):
                balance = book.spendable(money.AUTHOR)
                self.assertFalse(ledger.due(book, h - 1).writes)
                self.assertEqual(book.spendable(money.AUTHOR), balance)
                self.assertEqual(ledger.due(book, h).burned, 0)
                self.assertEqual(book.spendable(money.AUTHOR) - balance, part + (4000000 if i == 0 else 0))
                lot = book._read_safety(27, money.COMMIT + u8(0))
                self.assertEqual(lot.unpaid if lot else 0, sum(installments[i + 1:]))
                self.assertEqual(book.total, total)

    def test_reporter_net_after_both_fees(self):
        for h, seized, direct, burn, topup in (
            (2216, 4333719, 1083429, 3250290, 0),
            (2217, 250290, 62572, 187718, 937428),
            (28515, 0, 0, 0, 1000000),
        ):
            with self.subTest(height=h):
                book = money.minted_book()
                for due, _ in rewards.parts(333719, 200):
                    if due < h:
                        ledger.due(book, due)
                proof, landing, context, _, originals = self.claim._checked_claim(book)
                reporter = self.claim.reporter
                before = book.spendable(reporter.account)
                posted, reservation, post = self.claim._post(book, h - 1, proof, landing, context, originals)
                self.assertEqual(post['bills'][0]['status'], 0)
                self.assertEqual(book.spendable(reporter.account) - posted.spendable(reporter.account),
                                 post['burn'] + 1000000)
                ledger.due(posted, h)
                opening = self.claim._opening(posted, reservation.id, proof, h)
                final, opened = tx.settle(posted, [opening.signed(reporter)], money.NET, h, evidence=context)
                self.assertEqual(opened['bills'][0]['status'], 0)
                self.assertEqual(final._read_safety(31, money.COMMIT)[-4:], (seized, direct, burn, topup))
                self.assertEqual(final.spendable(reporter.account), before - post['burn'] - opened['burn'] + burn)
                self.assertEqual(final.roles(reporter.account)[30], 0)
                self.assertEqual(final._read_safety(39, u128(0)),
                                 Order(0, money.COMMIT, reporter.account, topup) if topup else None)
                credit = (17, u64(h + 100) + reporter.account)
                self.assertEqual(final.values.get(credit), V1 + u128(direct) if direct else None)
                self.assertEqual(rewards.closing_supply(book.total, post['burn'] + opened['burn'], 0), final.total)

    def test_seizure_and_fund_drought(self):
        book = money.minted_book(producer=money.AUTHOR)
        book._safety_write(35, Z, V1 + u64(1) + u64(0) + option(u64(199)))
        clearing = ledger.Clearing(money.COMMIT, 199, 200, money.BEFORE, money.AFTER, 1, 0, money.AUTHOR)
        book._post_clearing(200, clearing, [(money.COMMIT, money.AUTHOR, 9600, None)])
        original = book.copy()
        canceled, collected = self.claim._find(book.copy(), 2216)
        self.assertEqual(collected, (4333719, 1083429, 3250290, 0))
        self.assertTrue(canceled._read_safety(39, u128(0)).canceled)
        self.assertEqual(canceled.roles(money.AUTHOR), {17: 1, 27: 0, 29: 0, 30: 0, 39: 0})
        self.assertEqual(canceled.fund(2216, 0).burned, 0)
        self.assertEqual(canceled._read_safety(38, Z), (1, 1))

        funded = book.copy()
        funded.fund(249, 2000000)
        funded.fund(250, 0)
        self.assertEqual(funded._read_safety(27, money.COMMIT + u8(1)).schedule()[0], (2267, 500000))
        pledge = funded._read_safety(29, money.COMMIT)
        self.assertEqual(funded._holding_event(29, money.COMMIT, pledge)[0], 2217)
        seized, collected = self.claim._find(funded, 2216)
        self.assertEqual(collected, (6333719, 1583429, 4750290, 0))
        self.assertFalse(any(space in (27, 29, 30) for space, _ in seized.values))
        self.assertEqual(book.leaves, original.leaves)
        self.assertEqual(book.safety_due, original.safety_due)
        book.rebuild_safety_indices()
        self.assertEqual(book.roles(money.AUTHOR), {17: 1, 27: 1, 29: 1, 30: 0, 39: 1})
        self.assertEqual(book.blockers(), original.blockers())
        self.claim.test_missing_due_event_and_close_roles()

    def test_fifo_old_balance_and_joint_boundaries(self):
        from reference.py.nacre_ref import safety_economics as econ

        book = ledger.Ledger(safety_terms=money.TERMS)
        book._append_order(Order(0, money.BEFORE, money.PAYER, 1000000))
        book._safety_write(35, Z, V1 + u64(1) + u64(0) + option(u64(199)))
        repair = ledger.Clearing(money.COMMIT, 199, 200, money.BEFORE, money.AFTER, 1, 0, money.AUTHOR)
        book._post_clearing(200, repair, [(money.COMMIT, money.AUTHOR, 0, None)])
        book.fund(200, 1000000)
        self.assertEqual(book._read_safety(38, Z), (0, 2))
        self.assertEqual(book._read_safety(28, Z), 1000000)
        book.fund(201, 1999999)
        self.assertEqual(book._read_safety(38, Z), (1, 2))
        self.assertEqual(book.values[17, u64(301) + money.PAYER], V1 + u128(1000000))
        short = book.copy()
        self.assertFalse(short.fund(202, 0).writes)
        self.assertEqual(short._read_safety(28, Z), 1999999)
        book._safety_write(28, Z, V1 + u128(2000000))
        book.fund(202, 0)
        lot = book._read_safety(27, money.COMMIT + u8(1))
        self.assertEqual(lot.schedule()[0], (2219, 500000))
        self.assertEqual(book._read_safety(38, Z), (2, 2))
        for seq, key in enumerate((money.COMMIT, money.BEFORE), 2):
            order = Order(1, key, money.AUTHOR, 2000000)
            book._append_order(order)
            book._drop_order(seq, order)
            book._safety_write(39, u128(seq), replace(order, canceled=True).encode())
        book._append_order(Order(0, money.AFTER, money.PAYER, 1000000))
        book.fund(203, 1000000)
        self.assertEqual(book._read_safety(38, Z), (4, 5))
        self.assertEqual(book._read_safety(28, Z), 1000000)
        book.fund(204, 0)
        self.assertEqual(book._read_safety(38, Z), (5, 5))
        # The joint constraint holds or fails on these amounts. Block
        # validation takes only the bound values; offline modeled terms take
        # any amounts inside the search ranges that satisfy it.
        for bps, minimum, payment, joint in (
            (2500, 1000000, 2000000, True), (2500, 1999999, 2000000, True),
            (2500, 2000000, 2000000, False), (5000, 100000, 1999999, True),
            (5000, 100000, 2000000, False),
        ):
            with self.subTest(bps=bps, minimum=minimum, payment=payment):
                args = dict(finder_bps=bps, finder_minimum=minimum, repair_payment=payment)
                self.assertEqual(max(minimum, rewards.bp(4000000, bps)) + payment < 4000000, joint)
                self.assertEqual(parameters.self_report_bound(dict(
                    parameters.FOUNDING_MONEY, SafetyFinderBps=bps, FinderMinimum=minimum,
                    RepairPayment=payment)), joint)
                if (bps, minimum, payment) == (2500, 1000000, 2000000):
                    self.assertEqual(replace(money.TERMS, **args), money.TERMS)
                else:
                    with self.assertRaisesRegex(ValueError, "safety terms"):
                        replace(money.TERMS, **args)
                modeled = econ.ModelTerms(*econ.DEFAULT)
                if joint:
                    self.assertEqual(replace(modeled, **args).finder_minimum, minimum)
                else:
                    with self.assertRaisesRegex(ValueError, "modeled money terms"):
                        replace(modeled, **args)
        self.assertEqual(econ.DEFAULT, tuple(parameters.FOUNDING_MONEY.values()))


class SyntheticTrace(TestCase):
    def trace(self, path):
        from reference.py.nacre_ref import safety_economics as econ

        key = dict(run="synthetic run", seed=0, profile="disposable", branch="main")
        scenario = dict(
            provenance="synthetic", required_strata=["normal"], required_cost_classes=["filing"],
            runs=[dict(key, first_height=101, last_height=105, terms=list(econ.DEFAULT),
                       genesis="synthetic genesis", scenario="one enrollment and one report",
                       initial_balances={"author": 10_000_000, "reporter": 5_000_000},
                       operators=["one operator"], stratum="normal", load="normal")],
        )
        heights = [
            dict(key, height=h, gross=100_000_000 if h == 102 else 0, producer="producer", base=1,
                 billed_units=0, old_fund=None, contribution=None, backlog=None, fundings=[], cancellations=[],
                 maturities=[], vested=0, ending_spendable={})
            for h in range(101, 106)
        ]

        def attempt(h, seq, kind, actor, **fields):
            row = dict(key, height=h, sequence=seq, kind=kind, actor=actor, role_group=actor,
                       cost_class="filing", costs=dict.fromkeys(econ.COSTS, 0), status="included",
                       last_observed_height=105)
            return row | fields

        # At B = 1 each bill burns ceil(work / 1000000) = 1 (07 Fees).
        fees = dict(unit_limit=100, billed_units=20, fee_burn=1, tip=11, campaign="first",
                    commit="edit", reservation="reservation", cohort="early", age="early",
                    sponsor="self", competition="single")
        attempts = [
            attempt(101, 0, "entry", "author", funded_cohort=True, pledge_headrooms=[8_000_000], deadline=105),
            attempt(101, 1, "enrollment", "author", eligible=True, commitment_fee=1100,
                    snapshot_headroom=9_998_900, landing=102, commit="edit"),
            attempt(102, 0, "landing", "author", commit="edit", gain=9600),
            attempt(102, 1, "repair", "author", commit="edit", episode="first", mode="ordinary", campaign="fix"),
            attempt(102, 2, "report_commit", "reporter", inclusion_height=103, inclusion_sequence=0,
                    reporter_headroom=4_000_000, **fees),
            attempt(104, 0, "report_open", "reporter", verdict="positive", valid_timely=True, **fees),
            attempt(104, 1, "traffic", "reporter", status="reverted", unit_limit=10, billed_units=5, fee_burn=1, tip=3),
            attempt(105, 0, "traffic", "reporter", status="omitted", unit_limit=10, billed_units=5, fee_burn=1, tip=3),
            attempt(105, 1, "traffic", "reporter", status="unresolved", reason="observation ended"),
        ]
        (path / "scenario.json").write_text(json.dumps(scenario), encoding="utf-8")
        for name, rows in (("heights", heights), ("attempts", attempts)):
            (path / f"{name}.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        return scenario

    def test_synthetic_sweep_and_held_observations(self):
        from reference.py.nacre_ref import safety_economics as econ

        with TemporaryDirectory() as work:
            network = Path(work)
            self.trace(network)
            scenario, (run,) = econ.load(network)
            default = econ.Projection(run).run_replay(rewards.Terms(*econ.DEFAULT))
            self.assertEqual(default.levy, 1_000_000)
            self.assertEqual(default.order_stats()["canceled"], 1)
            self.assertEqual(default.order_history[0]["canceled"], 104)
            self.assertEqual(default.counts["seized"], 90_500_000)
            self.assertEqual(default.counts["direct"], 22_625_000)
            self.assertEqual(default.campaigns["first"].receipts, 0)
            self.assertEqual(default.campaigns["first"].locked_blocks, 1_000_000)
            self.assertEqual(default.fees["reporter"], 28)
            self.assertEqual(default.balance["reporter"], 4_999_972)
            funded = econ.Projection(run).run_replay(replace(econ.ModelTerms(*econ.DEFAULT), repair_payment=1_000_000))
            self.assertEqual(funded.order_history[0]["funded"], 103)
            self.assertEqual(funded.counts["seized"], 91_500_000)
            self.assertEqual(funded.campaigns["fix"].receipts, 0)
            self.assertEqual(econ.intervals([101, 100, 103]), [(100, 101), (103, 103)])
            self.assertEqual(econ.interval([None, 3], econ.p90, unbounded=True), (3, None))
            self.assertEqual(econ.minimum_finder_share([[(3, 4_000_001, 0, True)]], 1_000_000), 2500)
            self.assertEqual(econ.minimum_finder_share([[(3, 4_000_001, 0, False)]], 1_000_000), 5001)

            output = network / "economics"
            self.assertIsNone(econ.analyze(network, output))
            sheet = (output / "summary.md").read_text(encoding="utf-8")
            self.assertIn("hold, no supported choice", sheet)
            self.assertIn("Synthetic trace", sheet)
            self.assertIn("cost conversion pending", sheet)
            with (output / "candidates.csv").open(newline="", encoding="utf-8") as file:
                rows = list(csv.DictReader(file))
            self.assertGreater(len(rows), 6)
            self.assertTrue(all(row["selected"] == "False" for row in rows))
            with (output / "observations.csv").open(newline="", encoding="utf-8") as file:
                rows = list(csv.DictReader(file))
            omitted = next(row for row in rows if row["status"] == "omitted")
            self.assertEqual(json.loads(omitted["measures"])["settled_fee"], 0)
            unresolved = next(row for row in rows if row["status"] == "unresolved")
            self.assertEqual(json.loads(unresolved["measures"])["reason"], "observation ended")
            self.assertEqual({row["provenance"] for row in rows}, {"synthetic", "projection"})
            self.assertEqual(scenario["provenance"], "synthetic")
