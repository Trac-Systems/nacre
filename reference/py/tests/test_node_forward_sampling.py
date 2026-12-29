"""Private sampling prices, choices and restart on checked Python inputs."""
from collections import Counter
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import node_samples as samples, replay, verification
from reference.py.nacre_ref.consensus import Body, Pending
from reference.py.nacre_ref.nbe import MAX_U64, MAX_U128, Z
from reference.py.nacre_ref.node_jobs import JobExecution
from reference.py.nacre_ref.outcome import Family, Plan, Registry
from reference.py.tests import test_node_ordered_commitments as packages
from reference.py.tests import test_node_job_execution as execution
from reference.py.tests import test_node_price_vectors as prices
from reference.py.tests import test_verification as legacy


def set_values(settings, **updates):
    return {key: (updates.get(key[1], value[0]), *value[1:])
            if key[0] == 6 else value for key, value in settings.items()}


def context(model, after=None):
    return verification.Comparison(1, None, model, model if after is None else after)


class SamplingArithmetic(TestCase):
    def test_allocator_refusal_waits_instead_of_checking_rows(self):
        def verify(*_):
            self.fail("checked a row after the allocation failed")

        with (patch.object(samples, "sample_price", return_value=1),
              patch.object(samples, "sparse_draw", side_effect=MemoryError),
              self.assertRaisesRegex(Pending, "local sample memory")):
            samples.check_rows(Z, (None,), sum(samples.GROUPS), verify, bond=1)

    def test_expanded_roster_draws_each_stratum_in_order(self):
        registry = Registry(tuple(Family(i, class_=int(i == 3), enabled=True) for i in range(600)))
        schedule = Plan(1, (0,) * 600).schedule(registry)
        strata = samples.strata_for(samples.base_quotas(1, 32, 1), schedule.bands)
        selected = samples.draw_sample(1, 1, schedule.rows, strata, lambda _: 0)
        self.assertEqual((len(strata), len(selected)), (604, 650))
        self.assertEqual(selected, tuple(pos for start, _, take in strata for pos in range(start, start + take)))

    def test_quota_range_and_ceilings(self):
        for name, below, lo, above, upper_below, hi, overflow in (
            ("numerator", 0, 1, 2, 1023, 1024, 1025),
            ("denominator", 0, 1, 2, 1023, 1024, 1025),
            ("minimum", 0, 1, 2, 31, 32, 33),
        ):
            for value, legal in ((below, False), (lo, True), (above, True),
                                 (upper_below, True), (hi, True), (overflow, False)):
                with self.subTest(field=name, value=value):
                    kw = dict(numerator=1, denominator=1024, minimum=1)
                    kw[name] = value
                    if legal:
                        expected = tuple(min(z, max(kw["minimum"], -(-z * kw["numerator"] // kw["denominator"])))
                                         for z in samples.GROUPS)
                        self.assertEqual(samples.base_quotas(**kw), expected)
                    else:
                        with self.assertRaisesRegex(ValueError, "sample bounds"):
                            samples.base_quotas(**kw)
        for delta in (-1, 0, 1):
            with self.subTest(numerator_minus_denominator=delta):
                if delta <= 0:
                    self.assertEqual(samples.base_quotas(32 + delta, 32, 1),
                                     tuple(-(-z * (32 + delta) // 32) for z in samples.GROUPS))
                else:
                    with self.assertRaisesRegex(ValueError, "sample bounds"):
                        samples.base_quotas(32 + delta, 32, 1)
        for z, count in ((15, 1), (16, 1), (17, 1), (31, 1), (32, 1), (33, 2),
                         (63, 2), (64, 2), (65, 3)):
            self.assertEqual(samples.quota(z, 1, 32, 1), count)
        self.assertEqual([samples.quota(z, 1, 1024, 32) for z in (31, 32, 33)], [31, 32, 32])

    def test_sparse_shuffle_matches_dense_oracle_and_rejects_bad_entropy(self):
        frequencies = Counter()
        for source in product(range(5), range(4), range(3)):
            deck = list(range(5))
            for i, j in enumerate(source):
                deck[i], deck[i + j] = deck[i + j], deck[i]
            stream = iter(source)
            result = samples.sparse_draw(3, 5, lambda _: next(stream))
            self.assertEqual(result, sorted(deck[:3]))
            frequencies[tuple(result)] += 1
        self.assertEqual(len(frequencies), 10)
        self.assertEqual(set(frequencies.values()), {6})

        for n in (31, 32, 33, MAX_U64):
            with self.subTest(population=n), patch.object(samples.secrets._sysrand, "getrandbits",
                                                          side_effect=(n, n - 1)) as bits:
                self.assertEqual(samples.sparse_draw(1, n, samples.secrets.randbelow), [n - 1])
                self.assertEqual(bits.call_count, 2)
        for output in (-1, 0, 4, 5, 6, True):
            with self.subTest(output=output):
                if type(output) is int and 0 <= output < 5:
                    self.assertEqual(samples.sparse_draw(1, 5, lambda _: output), [output])
                else:
                    with self.assertRaisesRegex(OSError, "random bound"):
                        samples.sparse_draw(1, 5, lambda _: output)
        with patch.object(samples.secrets, "randbelow", side_effect=AssertionError("unexpected draw")):
            for count, size in ((0, 0), (0, 1), (1, 1), (32, 32), (MAX_U64, MAX_U64)):
                drawn = samples.sparse_draw(count, size, samples.secrets.randbelow)
                if count:
                    self.assertEqual(drawn, range(count))
                else:
                    self.assertFalse(drawn)
            for count, size in ((-1, 1), (2, 1), (1, MAX_U64 + 1)):
                with self.assertRaisesRegex(ValueError, "sample size"):
                    samples.sparse_draw(count, size, samples.secrets.randbelow)

    def test_launch_raised_and_320b_price_vectors(self):
        works = prices.endpoint_work()
        for layout, scale, level, rows, _, _, expected in prices.VECTORS["samples"]:
            with self.subTest(layout=layout, scale=scale, level=level):
                model = prices.Model(works[layout].p)
                schedule = prices.schedule_for(scale, prices.FACTORS[level])
                quotas = samples.base_quotas(1, 32, 1)
                self.assertEqual(sum(quotas) + sum(samples.quota(b.quota, 1, 32, 1) for b in schedule.bands), rows)
                self.assertEqual(samples.sample_price(context(model), quotas, schedule.bands, 500, 268435456), expected)
                strata = samples.strata_for(quotas, schedule.bands)
                choices = samples.draw_sample(2, 3, schedule.rows, strata, lambda _: 0)
                self.assertEqual(choices, tuple(sorted(set(choices))))
                self.assertEqual(len(choices), 2 * rows)
                self.assertEqual({index // schedule.rows for index in choices}, {0, 1})
                for start, size, count in strata:
                    self.assertEqual(sum(start <= i < start + size for i in choices[:rows]), count)
        schedule = prices.schedule_for(2, 2, "mixed")
        before, after = prices.Model(works["launch"].p), prices.Model(works["wider_residual"].p)
        quotes = [samples.sample_price(context(m), quotas, schedule.bands, 500, 268435456) for m in (before, after)]
        self.assertNotEqual(*quotes)
        self.assertEqual(samples.sample_price(context(before, after), quotas, schedule.bands, 500, 268435456),
                         (quotes[0] + quotes[1]) // 2)
        maximum = prices.VECTORS["samples"][-1][-1]
        with self.assertRaisesRegex(Pending, "local check budget"):
            samples.affordable_pairs((maximum,), 4, 1120000000000000, 0)
        self.assertEqual(samples.affordable_pairs((maximum,), 4, maximum, 0), 1)

    def test_costliest_budget_and_unsigned_boundaries(self):
        price = [3, 11, 5, 7]
        for need, q in ((11, 1), (18, 2), (23, 3), (26, 4)):
            for delta in (-1, 0, 1):
                with self.subTest(price=need, delta=delta):
                    if (q, delta) == (1, -1):
                        with self.assertRaisesRegex(Pending, "local check budget"):
                            samples.affordable_pairs(price, 4, 20 + need + delta, 20)
                    else:
                        self.assertEqual(samples.affordable_pairs(price, 4, 20 + need + delta, 20),
                                         q - (delta < 0))
        for limit in (0, 1, 2, 63, 64, 65):
            if 1 <= limit <= 64:
                self.assertEqual(samples.affordable_pairs([1] * 66, limit, 100, 0), limit)
            else:
                with self.assertRaisesRegex(ValueError, "sample budget bounds"):
                    samples.affordable_pairs([1] * 66, limit, 100, 0)
        for budget, auxiliary in ((9, 10), (10, 10), (11, 10)):
            if budget < auxiliary:
                with self.assertRaisesRegex(Pending, "local check budget"):
                    samples.affordable_pairs((), 4, budget, auxiliary)
            else:
                self.assertEqual(samples.affordable_pairs((), 4, budget, auxiliary), 0)
        for large in (MAX_U128 - 1, MAX_U128, MAX_U128 + 1):
            if large <= MAX_U128:
                self.assertEqual(samples.affordable_pairs((large, 2), 4, MAX_U128, 0), 1)
            else:
                with self.assertRaisesRegex(ValueError, "sample budget bounds"):
                    samples.affordable_pairs((), 4, large, large)
        r = 1544
        n = MAX_U64 // r
        for pairs in (n - 1, n, n + 1):
            for pos in (-1, 0, 1, r - 2, r - 1, r):
                if 0 <= pos < r and (pairs - 1) * r + pos <= MAX_U64:
                    self.assertEqual(samples.item_index(pairs - 1, pos, r, pairs), (pairs - 1) * r + pos)
                else:
                    with self.assertRaisesRegex(ValueError, "sample location|sample index overflow"):
                        samples.item_index(pairs - 1, pos, r, pairs)
        for index in (MAX_U64 - 1, MAX_U64, MAX_U64 + 1):
            if index <= MAX_U64:
                self.assertEqual(samples.item_index(index, 0, 1, index + 1), index)
            else:
                with self.assertRaisesRegex(ValueError, "sample index overflow"):
                    samples.item_index(index, 0, 1, index + 1)

    def test_checked_price_and_selection_widths(self):
        pair = context(prices.Model())
        for stop in (MAX_U128 - 1, MAX_U128, MAX_U128 + 1):
            with self.subTest(price=stop), patch.object(samples.Work, "check_endpoint", side_effect=(stop - 2, 2)):
                if stop <= MAX_U128:
                    self.assertEqual(samples.sample_price(pair, (30, 2, 16, 1), (), 500, 0), stop)
                else:
                    with self.assertRaisesRegex(ValueError, "sample work overflow"):
                        samples.sample_price(pair, (30, 2, 16, 1), (), 500, 0)
        fields = (
            ("block bytes", [(bytes(n), 1, 1544, n == 32) for n in (31, 32, 33)], "sample context"),
            ("bond", [(Z, n, 1544, 0 <= n <= MAX_U128)
                      for n in (-1, 0, 1, MAX_U128 - 1, MAX_U128, MAX_U128 + 1)], "sample context"),
            ("rows", [(Z, 1, n, 0 < n <= MAX_U64)
                      for n in (0, 1, 2, MAX_U64 - 1, MAX_U64, MAX_U64 + 1)], "sample table width"),
        )
        for field, cases, reason in fields:
            for block, bond, rows, legal in cases:
                with self.subTest(field=field, block_bytes=len(block), bond=bond, rows=rows):
                    exercised = []

                    def verify(index, positions):
                        exercised.append((index, positions.stop))
                        return 0

                    if legal:
                        self.assertEqual(samples.check_rows(block, (pair,), rows, verify, bond=bond, all_items=True),
                                         (range(1), 0))
                        self.assertEqual(exercised, [(0, rows)])
                    else:
                        with self.assertRaisesRegex(ValueError, reason):
                            samples.check_rows(block, (pair,), rows, verify, bond=bond, all_items=True)
                        self.assertFalse(exercised)

    def test_zero_bond_uses_production_cost_and_all_rows(self):
        raw_work, auxiliary = 70, 19
        actual = []
        pair = context(prices.Model())

        def verify(index, positions):
            actual.append((index, positions))

        with patch.object(samples.secrets, "randbelow", side_effect=AssertionError("unbonded draw")):
            for delta in (-1, 0, 1):
                with self.subTest(delta=delta):
                    settings = set_values(samples.defaults(), CheckBudget=raw_work + auxiliary + delta)
                    actual.clear()
                    if delta < 0:
                        with self.assertRaisesRegex(Pending, "local check budget"):
                            samples.check_rows(Z, (pair,), 1544, verify, bond=0, settings=settings,
                                               production_work=raw_work, auxiliary_checks=auxiliary)
                        self.assertFalse(actual)
                    else:
                        self.assertEqual(samples.check_rows(Z, (pair,), 1544, verify, bond=0, settings=settings,
                                                            production_work=raw_work, auxiliary_checks=auxiliary),
                                         (range(1544), None))
                        self.assertEqual(actual, [(0, range(1544))])


class HistoricalJournal(TestCase):
    @classmethod
    def setUpClass(cls):
        class Fixture(legacy.PaidScoreHistory):
            pass

        cls.addClassCleanup(Fixture.doClassCleanups)
        Fixture.setUpClass()
        cls.fixture = Fixture
        cls.good = cls.fixture.good
        cls.header = cls.good.child.header
        cls.raw = cls.fixture.body.encode()

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "choices"
        self.store = samples.ChoiceStore(self.path)
        self.args = (self.fixture.net, self.fixture.p, self.raw, self.fixture.payloads)
        self.pin = self.fixture.p
        self.plan = self.path / (self.header.id.hex() + ".plan")
        self.marker = self.path / (self.header.id.hex() + ".seen")

    def test_retry_after_interrupted_durable_choice_and_new_block_after_restart(self):
        index = replay.BranchIndex(self.pin, sample_store=self.store)
        with (patch.object(samples.secrets, "randbelow", return_value=0) as entropy,
              patch.object(verification, "score_item", side_effect=RuntimeError("local scorer")) as scorer):
            with self.assertRaisesRegex(RuntimeError, "local scorer"):
                index.stage(*self.args, header=self.header.encode())
            self.assertEqual(entropy.call_count, 49)
            self.assertEqual(scorer.call_count, 1)
        self.assertTrue(self.marker.exists() and self.plan.exists())
        self.assertNotIn(self.header.id, index.nodes)
        resumed = replay.BranchIndex.resume(self.pin, index.private_state(), sample_store=samples.ChoiceStore(self.path))
        with patch.object(samples.secrets, "randbelow", side_effect=AssertionError("repeated draw")):
            first = resumed.stage(*self.args, header=self.header.encode())
            self.assertEqual(first.checked, 49)
            self.assertIs(first, resumed.stage(*self.args, header=self.header.encode()))
            plan = self.plan.read_bytes()
            audit = resumed.stage(*self.args, header=self.header.encode(), all_items=True)
            self.assertEqual(audit.checked, 1544)
            self.assertEqual(self.plan.read_bytes(), plan)
            self.assertEqual((audit.child.id, audit.child.state, audit.work, audit.payout),
                             (self.good.child.id, self.good.child.state, self.good.work, self.good.payout))
        sibling = self.fixture.sibling(replace(self.header, time_ms=self.header.time_ms + 1),
                                        self.raw, self.header.item_root)
        next_index = replay.BranchIndex.resume(self.pin, resumed.private_state(),
                                               sample_store=samples.ChoiceStore(self.path))
        with patch.object(samples.secrets, "randbelow", side_effect=lambda n: n - 1) as entropy:
            other = next_index.stage(*self.args, header=sibling.encode())
        self.assertEqual(entropy.call_count, 49)
        self.assertNotEqual(other.checked_positions, first.checked_positions)
        self.assertEqual(other.checked, 49)
        next_index.add(replay.replay(self.fixture.net, other.child, Body().encode(), producer=self.fixture.producer))
        self.assertEqual(next_index.select().previous.id, sibling.id)
        detached = replay.BranchIndex.resume(self.pin, next_index.private_state(),
                                             sample_store=samples.ChoiceStore(self.path))
        with patch.object(samples.secrets, "randbelow", side_effect=AssertionError("rerolled a detached block")):
            returned = detached.stage(*self.args, header=self.header.encode())
        self.assertEqual(returned.checked_positions, first.checked_positions)

    def test_interrupted_first_plan_requires_verified_full_recovery(self):
        index = replay.BranchIndex(self.pin, sample_store=self.store)
        with (patch.object(self.store, "save", side_effect=OSError("interrupted write")),
              patch.object(samples.secrets, "randbelow", return_value=0) as entropy,
              patch.object(verification, "score_item", side_effect=AssertionError("scored before journal"))):
            with self.assertRaisesRegex(Pending, "local sample journal"):
                index.stage(*self.args, header=self.header.encode())
            self.assertEqual(entropy.call_count, 49)
        self.assertTrue(self.marker.exists())
        self.assertFalse(self.plan.exists())
        self.assertNotIn(self.header.id, index.nodes)
        with (patch.object(samples.secrets, "randbelow", side_effect=AssertionError("rerolled")),
              patch.object(verification, "score_item", wraps=verification.score_item) as scorer):
            resumed = replay.BranchIndex.resume(self.pin, sample_store=samples.ChoiceStore(self.path))
            result = resumed.stage(*self.args, header=self.header.encode())
            self.assertEqual(scorer.call_count, 3088)
        self.assertEqual(result.checked_positions, tuple(range(1544)))
        self.assertEqual(resumed.samples[self.header.id], samples.FULL_CHECK)
        self.assertTrue(self.plan.exists())

    def test_corrupt_prior_journal_fallback_detects_late_evidence(self):
        raw = self.fixture.bad_body.encode()
        pending = self.fixture.bad
        with patch.object(samples.secrets, "randbelow", return_value=1):
            index = replay.BranchIndex(self.pin, sample_store=self.store)
            partial = index.stage(self.fixture.net, self.pin, raw, self.fixture.payloads, header=pending.encode())
        self.assertEqual(partial.checked, 49)
        path = self.path / (pending.id.hex() + ".plan")
        path.write_bytes(path.read_bytes()[:-1])
        resumed = replay.BranchIndex.resume(self.pin, index.private_state(), sample_store=samples.ChoiceStore(self.path))
        with (patch.object(samples.secrets, "randbelow", side_effect=AssertionError("rerolled")),
              self.assertRaises(replay.Mismatch) as failed):
            resumed.stage(self.fixture.net, self.pin, raw, self.fixture.payloads, header=pending.encode())
        self.assertEqual(failed.exception.evidence, self.fixture.bad_table.dispute(pending.id, 0))
        self.assertNotIn(pending.id, resumed.nodes)
        self.assertIn(pending.id, resumed.excluded)

    def test_unusable_private_record_is_repaired_only_after_full_check(self):
        for fault in ("duplicate", "wrong band", "bad q", "missing marker", "short marker", "long marker",
                      "short record", "long record", "record version", "legacy stride", "wrong block", "wrong profile"):
            with self.subTest(fault=fault):
                self.marker.unlink(missing_ok=True)
                self.plan.unlink(missing_ok=True)
                index = replay.BranchIndex(self.pin, sample_store=self.store)
                with patch.object(samples.secrets, "randbelow", return_value=0):
                    result = index.stage(*self.args, header=self.header.encode())
                indices = result.checked_positions
                self.assertEqual(indices[-1], 1512)
                if fault == "missing marker":
                    self.marker.unlink()
                elif fault in ("short marker", "long marker"):
                    marker = self.marker.read_bytes()
                    self.marker.write_bytes(marker[:-1] if fault == "short marker" else marker + b"\0")
                elif fault in ("short record", "long record"):
                    raw = self.plan.read_bytes()
                    self.plan.write_bytes(raw[:-1] if fault == "short record" else raw + b"\0")
                elif fault == "record version":
                    raw = self.plan.read_bytes()[:-32]
                    record = raw[:3] + bytes((2,)) + raw[4:]
                    self.plan.write_bytes(record + sha256(record).digest())
                elif fault == "legacy stride":
                    prefix = self.plan.read_bytes()[:46]
                    body = prefix + b"".join(index.to_bytes(2, "little") for index in indices)
                    self.plan.write_bytes(body + sha256(body).digest())
                elif fault == "wrong block":
                    raw = self.plan.read_bytes()[:-32]
                    record = raw[:4] + Z + raw[36:]
                    self.plan.write_bytes(record + sha256(record).digest())
                else:
                    changed = {
                        "duplicate": (indices[1], *indices[1:]),
                        "wrong band": (*indices[:-1], 1511),
                        "bad q": indices[:-1],
                        "wrong profile": indices,
                    }[fault]
                    with self.store.locked(None) as lock:
                        self.store.save(lock, self.header.id, int(fault == "wrong profile"), 1544, changed, None)
                resumed = replay.BranchIndex.resume(self.pin, index.private_state(),
                                                    sample_store=samples.ChoiceStore(self.path))
                with patch.object(samples.secrets, "randbelow", side_effect=AssertionError("rerolled")):
                    recorded = self.plan.read_bytes()
                    with patch.object(verification, "score_item", side_effect=RuntimeError("local scorer")):
                        with self.assertRaisesRegex(RuntimeError, "local scorer"):
                            resumed.stage(*self.args, header=self.header.encode())
                    self.assertEqual(self.plan.read_bytes(), recorded)
                    self.assertEqual(resumed.stage(*self.args, header=self.header.encode()).checked, 1544)
                    with self.store.locked(None):
                        self.assertEqual(self.store.load(self.header.id, 0, 1544, 49, None),
                                         (samples.FULL_CHECK, True))

    def test_snapshot_without_matching_marker_and_version(self):
        index = replay.BranchIndex(self.pin)
        index.add(self.good)
        for defect in ("marker", "version"):
            with self.subTest(defect=defect), patch.object(samples.secrets, "randbelow",
                                                           side_effect=AssertionError("rerolled")):
                saved = index.private_state()
                if defect == "marker":
                    saved["known"].remove(self.header.id)
                else:
                    saved["sample_version"] = 0
                recovered = replay.BranchIndex.resume(self.pin, saved)
                self.assertEqual(recovered.stage(*self.args, header=self.header.encode()).checked, 1544)


class Policy1Sampling(TestCase):
    @classmethod
    def setUpClass(cls):
        packages.PackageCommitments.setUpClass()

    def setUp(self):
        pack = packages.PackageCommitments()
        self.addCleanup(pack.doCleanups)
        pack.setUp()
        self.pack = pack

    @contextmanager
    def bound_table(self, settings, *, columns=None):
        raw, head, _, _ = self.pack.landing(columns=columns)
        with (self.pack.package(raw, head, self.pack.draw.schedule) as package,
              JobExecution.for_test(settings, tokenizer=execution.tokenizer(), resources=self.pack.resources) as jobs):
            table = verification.Policy1ItemTable.read_package(package, head, self.pack.pairs, jobs=jobs)
            yield head, table, jobs

    def test_forward_gate_prices_before_draw_and_checks_both_shared_endpoints(self):
        tx = dict(check_work=133, filing=None)
        with self.bound_table(execution.SETTINGS) as (head, table, jobs):
            lookups = list(self.pack.lookups)
            quotas = samples.base_quotas(1, 32, 1)
            per_pair = sum(quotas) + len(table.pairs[0].draw.schedule.bands)
            required = sum(samples.sample_price(pair, quotas, pair.draw.schedule.bands, 500, 268435456)
                           for pair in table.pairs)
            budget = required + tx["check_work"]
            for delta in (-1, 0, 1):
                with self.subTest(delta=delta):
                    jobs.settings = set_values(execution.SETTINGS, CheckBudget=budget+delta)
                    with patch.object(jobs, "matches_endpoint", wraps=jobs.matches_endpoint) as calls:
                        row_ids = replay.check_forward_rows(head, table, tx, jobs=jobs, settings=jobs.settings,
                                                           production_work=0, randbelow=lambda n: n - 1)
                    count = 1 if delta == -1 else 2
                    self.assertEqual(len(row_ids), per_pair * count)
                    self.assertEqual(row_ids, tuple(sorted(set(row_ids))))
                    self.assertEqual(calls.call_count, 2 * len(row_ids))
                    if count == 2:
                        width = table.pairs[0].draw.schedule.rows
                        self.assertEqual(row_ids[:per_pair], tuple(index - width for index in row_ids[per_pair:]))
                        shared = table.pairs[0].after.id
                        hits = [call.args[1] for call in calls.call_args_list if call.args[2].model.id == shared]
                        self.assertEqual(len(hits), 2 * per_pair)
                        self.assertEqual(hits[:per_pair], hits[per_pair:])
            self.assertEqual(self.pack.lookups, lookups)
            jobs.settings = set_values(execution.SETTINGS, CheckBudget=required//2 + tx["check_work"] - 1)
            with (patch.object(samples.secrets, "randbelow", side_effect=AssertionError("entropy before budget")),
                  patch.object(jobs, "scorer", side_effect=AssertionError("scorer opened before budget")),
                  self.assertRaisesRegex(Pending, "local check budget")):
                replay.check_forward_rows(head, table, tx, jobs=jobs, settings=jobs.settings, production_work=0)

    def test_active_fraction_is_fixed_before_opening_scorers(self):
        with self.bound_table(execution.SETTINGS) as (head, table, jobs):
            for name, value in (("SampleNumerator", 1), ("SampleDenominator", 32), ("SampleMin", 1)):
                for delta in (-1, 0, 1):
                    with self.subTest(field=name, value=value + delta):
                        jobs.settings = set_values(execution.SETTINGS, **{name: value + delta})
                        if delta:
                            with (patch.object(samples.secrets, "randbelow", side_effect=AssertionError("drew with bad rules")),
                                  patch.object(jobs, "scorer", side_effect=AssertionError("opened scorers with bad rules")),
                                  self.assertRaisesRegex(ValueError, "policy 1 sample fraction")):
                                table.check(head.id, jobs=jobs, bond=head.bond)
                        else:
                            checked, proof = table.check(head.id, jobs=jobs, bond=head.bond, randbelow=lambda _: 0)
                            self.assertEqual((len(checked), proof), (100, None))

    def test_bad_selected_history_binds_real_evidence_and_full_mode_recovers(self):
        first, second = self.pack.columns
        target = self.pack.draw.schedule.rows - 1
        self.assertEqual(second[target].kind, 25)
        # Preserve the encoded length and failing terminal outcome.
        original = second[target].after_ids
        tampered = replace(second[target], after_ids=(int(original[0] == 0), *original[1:]))
        columns = first, (*second[:target], tampered)
        tx = dict(check_work=0, filing=None)
        with self.bound_table(execution.SETTINGS, columns=columns) as (head, table, jobs):
            checks = replay.check_forward_rows(head, table, tx, jobs=jobs, settings=jobs.settings,
                                               production_work=0, randbelow=lambda _: 0)
            wrong = self.pack.draw.schedule.rows + target
            self.assertNotIn(wrong, checks)
            for options in (dict(randbelow=lambda n: n - 1), dict(all_items=True)):
                with self.subTest(options=tuple(options)), self.assertRaises(replay.Mismatch) as failure:
                    replay.check_forward_rows(head, table, tx, jobs=jobs, settings=jobs.settings,
                                              production_work=0, **options)
                _, _, item = verification.bind_policy1_dispute(
                    failure.exception.evidence, head.id, table.pairs, head.item_count, table.root, jobs=jobs)
                self.assertEqual(item, tampered)

    def test_unknown_capacity_and_pinned_reader_wait_before_draw(self):
        tx = dict(check_work=0, filing=None)
        with self.bound_table(execution.SETTINGS) as (head, table, jobs):
            resources = self.pack.resources
            limit = self.pack.capacity

            def check():
                return replay.check_forward_rows(head, table, tx, jobs=jobs, settings=jobs.settings,
                                                 production_work=0)

            resident = resources._used[:]
            with (patch.object(samples.secrets, "randbelow", side_effect=AssertionError("drew with no capacity")),
                  patch.object(jobs, "scorer", side_effect=AssertionError("opened scorers with no capacity"))):
                self.pack.capacity = None
                with self.assertRaisesRegex(Pending, "local memory capacity"):
                    check()
                self.pack.capacity = limit
                with table.source.data.reserve_reader():
                    pinned = resources._used[:]
                    self.assertGreater(pinned[0], resident[0])
                    bands = len(table.pairs[0].draw.schedule.bands)
                    price_bytes = 8192 + 256 * bands
                    for delta in (-1, 0, 1):
                        self.pack.capacity = replace(limit, memory=pinned[0] + price_bytes + delta)
                        with patch.object(samples, "sample_price", wraps=samples.sample_price) as quote:
                            with self.assertRaisesRegex(Pending, "local memory capacity"):
                                check()
                        self.assertEqual(quote.call_count, len(table.pairs) if delta >= 0 else 0)
                        self.assertEqual(resources._used, pinned)
                    self.pack.capacity = limit
            self.assertEqual(resources._used, resident)
            with patch.object(samples.secrets, "randbelow", return_value=0):
                self.assertEqual(check(), check())
            self.assertEqual(resources._used, resident)

    def test_policy1_comparison_zero_and_full_mode_after_entropy_failure(self):
        framing = packages.framing
        draw = execution.Policy1Draw.for_migration(
            framing.NET, framing.TRANSITION, self.pack.old.id, execution.draw_vectors.CatalogAndDraw.base)
        pair = verification.Comparison(0, draw, self.pack.before, self.pack.before, execution.SCORER)
        with JobExecution.for_test(execution.SETTINGS, resources=self.pack.resources) as jobs:
            panel, count, digest = execution.encode_panel((pair,), (tuple(pair.produce(jobs)),))
            raw = framing.V7 + b"\0\0\1" + framing.TRANSITION + b"\0" + panel
            head = replace(framing.header(raw, item_count=count, item_root=digest),
                           height=2, parent=self.pack.old.id, time_ms=1200000, bond=1).mine(
                               self.pack.key, grant=framing.GRANT, ids=(framing.GENESIS, self.pack.old.id))
            head.check_work((framing.GENESIS, self.pack.old.id), (0, 600000), 8, framing.NET)
            with self.pack.package(raw, head, None, transition=framing.TRANSITION, migration=True) as package:
                table = verification.Policy1ItemTable.read_package(package, head, (pair,), jobs=jobs)
                tx = dict(check_work=133, filing=None)

                def check(**mode):
                    return replay.check_forward_rows(head, table, tx, jobs=jobs, settings=jobs.settings,
                                                     production_work=0, **mode)
                with patch.object(jobs, "generated_job", side_effect=AssertionError("generated on migration")):
                    sampled = check(randbelow=lambda _: 0)
                    self.assertEqual(len(sampled), 49)
                    self.assertEqual((sampled[0], sampled[-1]), (0, 1512))
                    store_path = Path(self.pack.resources.directory) / "choices"
                    store = samples.ChoiceStore(store_path)
                    with patch.object(samples.secrets, "randbelow", side_effect=OSError("entropy unavailable")):
                        self.assertEqual(check(store=store), range(1544))
                    with patch.object(samples.secrets, "randbelow", side_effect=AssertionError("rerolled")):
                        self.assertEqual(check(store=samples.ChoiceStore(store_path)), range(1544))
