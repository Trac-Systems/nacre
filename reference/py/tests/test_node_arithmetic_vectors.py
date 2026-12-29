"""Cross-check literal policy 1 arithmetic vectors on an isolated catalog."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from functools import cached_property, lru_cache
import json
from mmap import ACCESS_READ, mmap
from pathlib import Path
from tempfile import TemporaryFile, gettempdir
from threading import Event
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import capacity, exam, node_stats, outcome, rewards, upgrade
from reference.py.nacre_ref.bounties import BountyOpen
from reference.py.nacre_ref.catalog import View
from reference.py.nacre_ref.consensus import Accepted, Pending, target
from reference.py.nacre_ref.edits import Change, Edit, RELEASE, credit, prune_gain
from reference.py.nacre_ref.ledger import Account, Ledger
from reference.py.nacre_ref.model import Model, TINY
from reference.py.nacre_ref.nbe import H, Reader
from reference.py.nacre_ref.node_jobs import JobExecution
from reference.py.nacre_ref.node_rows import checked_item_count, scan_items
from reference.py.nacre_ref.node_stream import Reservations, Resources
from reference.py.nacre_ref.parameters import inventory
from reference.py.nacre_ref.scorer import SCORER, Work
from reference.py.nacre_ref.verification import Comparison, ItemResult, ItemTable
from reference.py.tests import test_node_pool_draw as catalog_fixture
from reference.py.tests import test_node_job_execution as execution_fixture
from reference.py.tests.test_edits import RECIPE

VECTORS = Path(__file__).resolve().parents[2] / "traces-node" / "arithmetic"
SEED = bytes(range(32))
QUOTAS = (300, 200, 120, 120, 100, 100, 60, 64, 48, 48, 48, 48, 48, 48, 48, 48, 64,
          4, 4, 4, 4, 4, 4, 4, 4)
CHECKS = {9: 1, 15: 1, 16: 2}
F = 4_294_967_296
U64 = 18_446_744_073_709_551_615
U128 = 340_282_366_920_938_463_463_374_607_431_768_211_455
LOSS_MAX = 288_621_802_291_200
DECISION = ("D", "se", "threshold", "guards_pass", "quality_pass")


def vector_rows(pair, recipe):
    """Expand a complete sparse recipe. Coordinates come from the checked draw."""
    overrides = {}
    for kind, first, length, left, right in recipe["stored"]:
        for index in range(first, first + length):
            key = kind, index
            if key in overrides or not 0 <= index < QUOTAS[kind]:
                raise AssertionError(f"invalid stored span {key}")
            overrides[key] = left, right
    counts = dict.fromkeys(range(25), 0)
    for position, ((kind, _, _), ordinal) in enumerate(zip(pair.draw.jobs, pair.draw.ordinals, strict=True)):
        neutral = [0, [0] * CHECKS.get(kind, 0)]
        a, b = overrides.get((kind, counts[kind]), (neutral, neutral))
        counts[kind] += 1
        yield ItemResult(pair.number, position, kind, ordinal, tuple(a), tuple(b))
    if tuple(counts.values()) != QUOTAS:
        raise AssertionError("stored recipe quotas do not match the draw")

    changes = {(family, level): (wins, losses, ties) for family, level, wins, losses, ties in recipe["outcomes"]}
    for band in pair.draw.schedule.bands:
        wins, losses, ties = changes.pop((band.family.id, band.level), (0, 0, 0))
        for index in range(band.quota):
            before = F if wins <= index < wins + losses + ties else 0
            after = F if index < wins or wins + losses <= index < wins + losses + ties else 0
            yield ItemResult(pair.number, band.first + index, 25, index, (before, []), (after, []))
    if changes:
        raise AssertionError(f"recipe names unscheduled bands {changes}")


def fixed_id(value):
    return bytes([value]) * 32


class ArithmeticVectors(TestCase):
    @classmethod
    def setUpClass(cls):
        catalog_fixture.CatalogAndDraw.setUpClass()
        cls.catalogs = catalog_fixture.CatalogAndDraw
        with (VECTORS / "statistics.jsonl").open(encoding="utf-8") as source:
            recipes = [json.loads(line) for line in source]
        cls.recipes = {recipe["name"]: recipe for recipe in recipes}
        if len(cls.recipes) != len(recipes):
            raise AssertionError("duplicate recipe name")
        cls.settlement = json.loads((VECTORS / "settlement.json").read_text(encoding="utf-8"))
        cls.settings = inventory(active=True)

    @classmethod
    @lru_cache(maxsize=24)
    def draw(cls, enabled, scale, levels, seed):
        registry = catalog_fixture.roster(enabled)
        raw = catalog_fixture.pool3(cls.catalogs.old_raw, registry)
        pool = H("exam-pool", raw)
        source = cls.catalogs.load(pool, {**cls.catalogs.objects, (30, pool): raw}, registry=registry)
        values = dict(levels)
        plan = outcome.Plan(scale, tuple(values.get(i, 0) for i in range(32)))
        return exam.Policy1Draw.from_view(seed, View(source), outcome.FrozenPlan(registry, plan))

    @cached_property
    def model(self):
        return Model()

    def pair(self, name, number=1, *, before=None, after=None, seed=SEED):
        recipe = self.recipes[name]
        levels = tuple((int(k), v) for k, v in recipe["levels"].items())
        draw = self.draw(tuple(recipe["enabled"]), recipe["scale"], levels, seed)
        return Comparison(number, draw, before or self.model, after or self.model, SCORER)

    def verify_statistics(self, pair, recipe):
        expected = recipe["expected"]
        ceilings = []
        tally = []
        success_sums = []
        weighted_quota = []

        def observed_ratio(numerator, divisor):
            result = exam._ceil_ratio(numerator, divisor)
            ceilings.append([numerator, divisor, result])
            return result

        def observed_width(value, stage):
            result = exam._u128(value, stage)
            if stage == "outcome success sum":
                success_sums.append(result)
            if stage == "outcome weight divisor":
                weighted_quota.append(result)
            return result

        def observed_outcomes(schedule, base, variance, counts):
            self.assertEqual(list(base), expected["base"])
            self.assertEqual(variance, sum(v[-1] for v in expected["stored_variance"]))

            def observed_counts():
                for count in counts:
                    tally.append(list(count))
                    yield count

            return outcome.score_outcomes(schedule, base, variance, observed_counts())

        with (patch.object(outcome, "_ceil_ratio", side_effect=observed_ratio),
              patch.object(outcome, "_u128", side_effect=observed_width),
              patch.object(outcome, "_standard_error", wraps=exam._standard_error) as total,
              patch.object(node_stats, "score_outcomes", side_effect=observed_outcomes)):
            stats = node_stats.paired_statistics(pair, vector_rows(pair, recipe), self.settings)
        total.assert_called_once_with(expected["variance_total"])
        self.assertEqual(weighted_quota, [expected["weight_divisor"]])
        self.assertEqual(success_sums[-2:] or [0, 0], expected["weighted_successes"])
        self.assertEqual([stats[k] for k in DECISION], expected["decision"])
        for field, column in (("loss", "L"), ("behavior", "B"), ("endpoints", "U")):
            self.assertEqual([stats["before"][column], stats["after"][column]], expected[field])

        bands = expected["bands"]
        self.assertEqual([(b.family.id, b.level, b.quota) for b in pair.draw.schedule.bands],
                         [tuple(v[:3]) for v in bands])
        self.assertEqual(tally, [v[3:7] for v in bands])
        self.assertEqual(ceilings, [v[7:10] for v in bands])
        self.assertEqual(stats["outcome_guards_pass"], all(v[-1] for v in bands))
        old_ceilings = {kind: ceiling for kind, _, _, ceiling in expected["stored_variance"]}
        self.assertEqual(stats["variance"], [old_ceilings.get(k, 0) for k in range(17)])
        old_guards = {(k, c): (a, b, passes) for k, c, a, b, passes in expected["guards"]}
        actual_guards = [(g["kind"], g["column"], g["n"], g["margin"], g["before"], g["after"], g["passed"])
                         for g in stats["guards"]]
        self.assertEqual(actual_guards, [
            (k, c, n, 0 if c or k >= 17 else 42_949_673 if k < 7 else 21_474_836,
             *old_guards.get((k, c), (0, 0, True)))
            for k, n in enumerate(QUOTAS) for c in range(1 + CHECKS.get(k, 0))
        ])
        return stats

    def test_literal_statistics_matrix(self):
        for name, recipe in self.recipes.items():
            with self.subTest(recipe=name):
                pair = self.pair(name)
                stats = self.verify_statistics(pair, recipe)
                if name.startswith("band-") or name == "all-old-vetoes-and-band-veto":
                    schedule = pair.draw.schedule
                    for band, expected in zip(schedule.bands, recipe["expected"]["bands"], strict=True):
                        isolated = replace(schedule, bands=(replace(band, first=1544),), rows=1544 + band.quota)
                        self.assertEqual(outcome.score_outcomes(isolated, (0, 0), 0, (expected[3:7],))[2],
                                         expected[-1], (band.family.id, band.level))
                if name == "separate-ceilings":
                    expected = recipe["expected"]
                    self.assertEqual((stats["variance"].count(1), expected["ceiling_of_exact_sum"],
                                      stats["se"]), (5, 1, 3))

    def test_individual_stored_ceilings_use_paired_differences(self):
        name = "separate-ceilings"
        recipe = self.recipes[name]
        with patch.object(exam, "_ceil_ratio", wraps=exam._ceil_ratio) as observed:
            node_stats.paired_statistics(self.pair(name), vector_rows(self.pair(name), recipe), self.settings)
        formulas = {k: (num, den) for k, num, den, _ in recipe["expected"]["stored_variance"]}
        self.assertEqual([call.args for call in observed.call_args_list],
                         [formulas.get(k, (0, (n-1) * (1_000_000 if k < 7 else 4_194_304)))
                          for k, n in enumerate(QUOTAS[:17])])

    def test_telescope_and_changed_draw_binding(self):
        names = ("telescope-ab", "telescope-bc", "telescope-ac")
        pairs = tuple(self.pair(name, 2 if name.endswith("bc") else 1) for name in names)
        rows = [tuple(vector_rows(pair, self.recipes[name])) for pair, name in zip(pairs, names)]
        self.assertEqual([row.child for row in rows[0]], [row.baseline for row in rows[1]])
        ab, bc, ac = [node_stats.paired_statistics(pair, iter(items)) for pair, items in zip(pairs, rows, strict=True)]
        self.assertEqual((ab["D"], bc["D"], ac["D"], ab["after"]["U"], bc["before"]["U"]),
                         (0, 1, 1, 8388608, 8388608))

        # Root rebuilt over the new Draw and every row before attempting the inner check.
        old = self.pair("telescope-ab", seed=bytes(32))
        self.assertNotEqual(old.draw.id, pairs[0].draw.id)
        changed = replace(pairs[1], draw=old.draw)
        before, after = (tuple(vector_rows(pair, self.recipes[name]))
                         for pair, name in zip((pairs[0], changed), names))
        # History placeholders are for this framing-stage check only.
        before, after = tuple(tuple(replace(r, before_ids=(154820,), after_ids=(154820,))
                                    if r.kind >= 17 else r for r in column) for column in (before, after))
        data, count, root = execution_fixture.encode_panel((pairs[0], changed), (before, after))
        reader = Reader(data)
        with self.assertRaisesRegex(ValueError, "^changed-draw$"):
            scan_items(reader, (pairs[0], changed), count, root)
        self.assertEqual(reader.pos, 0)

    def test_credit_record_and_edit_boundary(self):
        vectors = self.settlement
        rate = vectors["cells_per_tick"]
        for row in vectors["credit"]:
            with self.subTest(saved=row["saved"], after=row["after"]):
                ticks, low = credit(row["minimum"], row["after"], rate)
                self.assertEqual((ticks, low, row["minimum"] - low - ticks*rate),
                                 (row["ticks"], min(row["minimum"], row["after"]), row["remainder"]))
        history = vectors["record_low"]
        before = low = history["initial_cells"]
        for step in history["steps"]:
            self.assertEqual(prune_gain(before, step["size"], low, 4295, rate),
                             (step["gain"], step["credit"], step["minimum"]))
            before, low = step["size"], step["minimum"]
        self.assertEqual(prune_gain(128100, 128099, 128100, 4295, rate), (4295, 0, 128099))
        self.assertEqual(prune_gain(153720, 124257, 128100, 4295, rate), (4298, 3, 124257))

        for name, before, after, low, earned, gain, error in vectors["edit"]:
            with self.subTest(recipe=name, size=before, minimum=low, credit=earned, stage=error):
                checked = self.pair(name)
                stats = node_stats.paired_statistics(checked, vector_rows(checked, self.recipes[name]))
                self.assertEqual([stats[key] for key in DECISION], self.recipes[name]["expected"]["decision"])
                # The row evaluation is real. Only cell counts are injected to reach exact boundaries.
                pair = replace(checked, before=SimpleNamespace(size=before),
                               after=SimpleNamespace(size=after, id=checked.after.id))
                claim = Accepted(b"", self.recipes[name]["expected"]["decision"][0], earned, gain, pair.after.id)
                if error:
                    with self.assertRaisesRegex(ValueError, f"^{error}$"):
                        node_stats.admit_edit(pair, claim, low, stats)
                else:
                    expect = gain, min(low, after)
                    self.assertEqual(node_stats.admit_edit(pair, claim, low, stats), expect)
                    for key, stage in (("quality", "quality"), ("gain", "gain and credit"),
                                       ("credit", "gain and credit")):
                        for offset in (-1, 1):
                            incorrect = replace(claim, **{key: getattr(claim, key) + offset})
                            with self.assertRaisesRegex(ValueError, f"^{stage}$"):
                                node_stats.admit_edit(pair, incorrect, low, stats)
                    self.assertEqual(node_stats.admit_edit(pair, claim, low, stats), expect)

    def arithmetic_prefix(self, names, models=None):
        """Use measured verdict rows with the prefix arithmetic entry point."""
        models = models or (self.model,) * (len(names) + 1)
        pairs = tuple(self.pair(name, i, before=before, after=after)
                      for i, (name, before, after) in enumerate(zip(names, models[:-1], models[1:], strict=True), 1))
        expected = [self.recipes[name]["expected"]["decision"][0] for name in names]
        claims = tuple(Accepted(b"", gain, 0, max(1, gain), pair.after.id) for gain, pair in zip(expected, pairs))
        table = SimpleNamespace(pairs=pairs, iter_pair=lambda i: vector_rows(pairs[i], self.recipes[names[i]]))
        for i in range(1, len(pairs)):
            self.assertEqual([r.child for r in table.iter_pair(i-1)], [r.baseline for r in table.iter_pair(i)])
        return table, claims

    def test_live_demand_and_aggregate_boundaries(self):
        for amount, stage in self.settlement["aggregate"]:
            with self.subTest(total=amount):
                table, claims = self.arithmetic_prefix(("demand-first", f"demand-second-{amount}"))
                if stage:
                    with self.assertRaisesRegex(ValueError, f"^{stage}$"):
                        node_stats.admit_prefix(table, claims, self.model.size, 17180)
                else:
                    self.assertEqual(node_stats.admit_prefix(table, claims, self.model.size, 17180),
                                     (amount, self.model.size))
        for row in self.settlement["clock"]:
            with self.subTest(height=row["height"], reset=row["reset"], previous=row["previous"]):
                self.assertEqual(row["height"], row["parent"]+1)
                j = (row["parent"]-row["reset"]) // 18
                self.assertEqual(j, row["retries"])
                actual = target(row["successes"], row["previous"], j, self.settings)
                self.assertEqual(actual, row["demand"])
                if row["anchor"] < row["reset"] <= row["parent"] and row["previous"] == 17180:
                    self.assertEqual(target((0,), 17180, row["anchor"]//18, self.settings), 8590)
                    self.assertEqual(actual, 17180)

        for step, expected in ((1, 8000), (2, 7000), (3, 7000)):
            heights = tuple(step * i for i in range(156))
            self.assertEqual(target(heights, 8000, 0, self.settings), expected)
        for retry in (62, 63, 64, U64-1, U64):
            self.assertEqual(target((0,), 17180, retry, self.settings), 4295)
        for retry in (-1, U64+1):
            with self.assertRaises(ValueError):
                target((0,), 17180, retry, self.settings)

    def check_award(self, name, gains):
        fixture = self.settlement["awards"][name]
        self.assertEqual(gains, fixture["gains"])
        producer, pool, mint = rewards.block_awards(fixture["gross"], 0)
        self.assertEqual((producer, pool, mint), (fixture["producer"], fixture["author_pool"], fixture["mint"]))
        self.assertEqual(rewards.apportion(pool, gains), fixture["split"])

    def test_peak_prefix_rejects_before_reading_second_pair_and_apportions(self):
        for wins in (32, 33, 34):
            with self.subTest(wins=wins):
                table, claims = self.arithmetic_prefix((f"peak-retrieval-{wins}", f"peak-loss-after-{wins}"))
                with patch.object(table, "iter_pair", wraps=table.iter_pair) as read:
                    if wins == 32:
                        self.assertGreater(sum(claim.gain for claim in claims), 17180)
                        with self.assertRaisesRegex(ValueError, "^quality$"):
                            node_stats.admit_prefix(table, claims, self.model.size, 17180)
                        read.assert_called_once_with(0)
                        continue
                    total, _ = node_stats.admit_prefix(table, claims, self.model.size, 17180)
                    self.assertEqual(total, {33: 6488064, 34: 6619136}[wins])
                if wins == 33:
                    gross, _, _ = rewards.reward(12960, 0)
                    self.assertEqual(gross, 5000000000)
                    self.check_award("peak", [claim.gain for claim in claims])

        bad, claims = self.arithmetic_prefix(("illustrative-a", "illustrative-b-after-a"))
        with self.assertRaisesRegex(ValueError, "^quality gain$"):
            node_stats.admit_prefix(bad, claims, self.model.size, 17180)
        good, claims = self.arithmetic_prefix(("illustrative-a", "illustrative-c-after-a"))
        one, single = self.arithmetic_prefix(("illustrative-a",))
        with self.assertRaisesRegex(ValueError, "^demand$"):
            node_stats.admit_prefix(one, single, self.model.size, 17180)
        self.assertEqual(node_stats.admit_prefix(good, claims, self.model.size, 17180)[0], 17600)
        self.check_award("illustrative", [claim.gain for claim in claims])
        tie = self.settlement["tied_remainders"]
        self.assertEqual(rewards.apportion(tie["amount"], tie["gains"]), tie["expected"])

    def test_numeric_domains_and_checked_widths(self):
        def check_bounds(call, low, high, error):
            for value in (low-1, low, low+1, high-1, high, high+1):
                with self.subTest(field=error, value=value):
                    if low <= value <= high:
                        self.assertEqual(call(value), value)
                    else:
                        with self.assertRaisesRegex(ValueError, error):
                            call(value)

        check_bounds(lambda value: exam._u128(value, "unsigned intermediate"), 0, U128, "unsigned intermediate")
        check_bounds(lambda value: exam._signed_magnitude(value, "signed intermediate"), -U128, U128,
                     "signed intermediate")
        check_bounds(lambda value: exam._i64(value, "signed result"), -(1 << 63), (1 << 63)-1, "signed result")
        check_bounds(lambda value: credit(value, 0, 1)[0], 0, U64, "size range|prune credit")
        check_bounds(lambda value: checked_item_count(value, 1), 0, U64, "item count inputs")
        check_bounds(lambda value: checked_item_count(1, value), 0, U64, "item count inputs")
        for value in (U64//2104-1, U64//2104, U64//2104+1):
            with self.subTest(rows=2104, comparisons=value):
                if value <= U64//2104:
                    self.assertEqual(checked_item_count(2104, value), 2104*value)
                else:
                    with self.assertRaisesRegex(ValueError, "item count overflow"):
                        checked_item_count(2104, value)
        for rate in (0, 1, 2, F-1, F, F+1):
            with self.subTest(cells_per_tick=rate):
                if 1 <= rate <= F:
                    self.assertEqual(credit(F+1, 0, rate), ({1: F+1, 2: F//2, F-1: 1, F: 1}[rate], 0))
                else:
                    with self.assertRaisesRegex(ValueError, "cells per tick"):
                        credit(F+1, 0, rate)
        for total in (U64-1, U64, U64+1):
            with self.subTest(gross_gain=total):
                if total <= U64:
                    self.assertEqual(prune_gain(1, 0, total-1, 1, 1), (total, total-1, 0))
                else:
                    with self.assertRaisesRegex(ValueError, "gross gain"):
                        prune_gain(1, 0, total-1, 1, 1)

        for center, inclusive in ((0, 0), (1, 1), (7, 7), (U64, U64)):
            for offset in (-1, 0, 1):
                value = center**2 + offset
                with self.subTest(variance_sum=value):
                    if 0 <= value <= U64**2:
                        self.assertEqual(exam._standard_error(value), 0 if value == 0 else inclusive + (offset > 0))
                    else:
                        with self.assertRaisesRegex(ValueError, "variance sum|standard error width"):
                            exam._standard_error(value)
        for weight, stage in ((2048, "loss utility product"), (1000, "behavior utility product")):
            for operand in (U128//weight-1, U128//weight, U128//weight+1):
                terms = (operand, 0) if weight == 2048 else (0, operand)
                with self.subTest(field=stage, value=operand):
                    if operand <= U128//weight:
                        self.assertEqual(exam._base_utility(*terms), operand*weight)
                    else:
                        with self.assertRaisesRegex(ValueError, stage):
                            exam._base_utility(*terms)
        for loss, behavior, value in (
                (30, 340282366920938463463374607431768150, U128-15),
                (51, 340282366920938463463374607431768107, U128-7),
                (72, 340282366920938463463374607431768064, U128+1)):
            with self.subTest(stored_sum=value):
                self.assertEqual(2048*loss+1000*behavior, value)
                if value <= U128:
                    self.assertEqual(exam._base_utility(loss, behavior), value)
                else:
                    with self.assertRaisesRegex(ValueError, "stored utility sum"):
                        exam._base_utility(loss, behavior)
        for numerator, expected in ((6, 1), (7, 1), (8, 2), (13, 2), (14, 2), (15, 3)):
            self.assertEqual(exam._ceil_ratio(numerator, 7), expected)

        for field, values in (("Floor", (0, 1, 2, F-1, F, F+1)), ("ZScore", (7, 8, 9))):
            for value in values:
                key = 6, field
                settings = self.settings | {key: (value, *self.settings[key][1:])}
                if field == "Floor" and 1 <= value <= F or field == "ZScore" and value == 8:
                    expected = value if field == "Floor" else 4295
                    self.assertEqual(exam._paired_result((0, 4295), U64, True, settings)["threshold"],
                                     expected + 147_573_952_589_676_412_920)
                else:
                    with self.assertRaisesRegex(ValueError, "gain threshold settings"):
                        exam._paired_result((0, 4295), 2, True, settings)
        for edge in (-(1 << 63), (1 << 63)-1):
            for quality in (edge-1, edge, edge+1):
                if -(1 << 63) <= quality < 1 << 63:
                    self.assertEqual(exam._paired_result((0, quality), 2, True, self.settings)["D"], quality)
                else:
                    with self.assertRaisesRegex(ValueError, "quality gain width"):
                        exam._paired_result((0, quality), 2, True, self.settings)

        schedule = self.pair("example-f3-r1-33-0").draw.schedule
        band = schedule.bands[-1]
        one = replace(schedule, bands=(replace(band, first=1544),), rows=1560)
        clean = outcome.score_outcomes(one, (0, 0), 0, ((0, 0, 0, 16),))
        for count, stage in (((0, 0, 0, 15), "outcome verdict quota"),
                             ((0, 0, 0, 17), "outcome verdict counts"),
                             ((1, 0, 0, 16), "outcome verdict quota"),
                             ((-1, 1, 0, 16), "outcome verdict counts")):
            with self.subTest(count=count):
                with self.assertRaisesRegex(ValueError, stage):
                    outcome.score_outcomes(one, (0, 0), 0, (count,))
                self.assertEqual(outcome.score_outcomes(one, (0, 0), 0, ((0, 0, 0, 16),)), clean)
        # One win in a 16-row short band adds exactly (2^24)^2 ticks squared.
        variance = 281_474_976_710_656
        self.assertEqual(outcome.score_outcomes(one, (0, 0), 0, ((1, 0, 0, 15),)),
                         ((0, 16_777_216), 16_777_216, True))
        for value in (U128-1, U128, U128+1):
            stage = "variance sum" if value > U128 else "standard error width"
            with self.assertRaisesRegex(ValueError, stage):
                outcome.score_outcomes(one, (0, 0), value-variance, ((1, 0, 0, 15),))

    def test_row_neighbor_domains_and_retry(self):
        name = "all-failure-ties"
        pair = self.pair(name)
        rows = list(vector_rows(pair, self.recipes[name]))
        clean = node_stats.paired_statistics(pair, iter(rows))
        for position in (0, 999, 1000, 1511, 1512, 1543, 1544, len(rows)-1):
            item = rows[position]
            for field in ("comparison", "position", "kind", "ordinal"):
                for offset in (-1, 0, 1):
                    candidate = replace(item, **{field: getattr(item, field)+offset})
                    altered = (*rows[:position], candidate, *rows[position+1:])
                    with self.subTest(position=position, field=field, offset=offset):
                        if offset == 0:
                            self.assertEqual(node_stats.paired_statistics(pair, iter(altered)), clean)
                        else:
                            stage = "statistics comparison" if field == "comparison" else "statistics row order"
                            with self.assertRaisesRegex(ValueError, stage):
                                node_stats.paired_statistics(pair, iter(altered))
        for kind in (0, 7, 9, 15, 16, 17, 25):
            position = next(i for i, row in enumerate(rows) if row.kind == kind)
            item = rows[position]
            upper = LOSS_MAX if kind < 7 else F
            for field in ("baseline", "child"):
                amount, checks = getattr(item, field)
                trials = [((value, checks), value in (0, F) if kind >= 17 else 0 <= value <= upper, "invalid encoding")
                          for value in (-1, 0, 1, upper-1, upper, upper+1)]
                for n in (len(checks)-1, len(checks), len(checks)+1):
                    if n >= 0:
                        trials.append(((amount, [0]*n), n == len(checks), "check count"))
                for c in range(len(checks)):
                    for value in (-1, 0, 1, F-1, F, F+1):
                        valid = 0 <= value <= F if kind == 9 else value in (0, F)
                        trials.append(((amount, [*checks[:c], value, *checks[c+1:]]), valid, "invalid encoding"))
                for score, valid, stage in trials:
                    with self.subTest(kind=kind, side=field, score=score):
                        changed = replace(item, **{field: score})
                        altered = (*rows[:position], changed, *rows[position+1:])
                        if valid:
                            node_stats.paired_statistics(pair, iter(altered))
                        else:
                            with self.assertRaisesRegex(ValueError, stage):
                                node_stats.paired_statistics(pair, iter(altered))
        for altered, stage in ((rows[:-1], "statistics row count"),
                               (rows + rows[-1:], "statistics row count"),
                               (rows[:-1] + rows[-2:-1], "statistics row order")):
            with self.assertRaisesRegex(ValueError, stage):
                node_stats.paired_statistics(pair, iter(altered))
            self.assertEqual(node_stats.paired_statistics(pair, iter(rows)), clean)

    def test_tag_signal_facts_and_awards_on_private_prefix(self):
        models = tuple(execution_fixture.transitions((token,)) for token in (1, 2, 3))
        names = "peak-retrieval-33", "peak-loss-after-33"
        table, claims = self.arithmetic_prefix(names, models)
        total, low = node_stats.admit_prefix(table, claims, models[0].size, 17180)
        self.assertEqual((total, low), (6488064, models[2].size))

        producer, first, second, bounty, rules = (fixed_id(n) for n in range(1, 6))
        first_commit, second_commit = (fixed_id(n) for n in (6, 7))
        effects = self.settlement["peak_effects"]
        height = effects["height"]
        opening = effects["opening_supply"]
        parent = Ledger({first: Account(opening)})
        parent.settings = self.settings
        work = effects["bounty_work"]
        terms = BountyOpen(effects["bounty_amount"], fixed_id(11), work, 1, height, height+1)
        terms.open(parent, bounty, first, height-18, 10*work)
        parent.proposals = {bit: upgrade.ProposalState(fixed_id(id_), bit, 12097, 14113, rules, None, status=1)
                            for bit, id_ in effects["landing"]}
        gains = [claim.gain for claim in claims]
        facts = ((first_commit, first, gains[0], bounty), (second_commit, second, gains[1], bounty))
        anchor = {bit: fixed_id(id_) for bit, id_ in effects["anchor"]}
        permitted = upgrade.signal_mask(anchor, upgrade.started(parent))
        self.assertEqual(permitted, 1)
        initial = parent.committed_root(), parent.leaves, parent.total

        def settle_private(votes):
            book = parent.copy()
            for position, (fact, pair) in enumerate(zip(facts, table.pairs, strict=True)):
                book.bounties[bounty].tag(book, height, position, fact, pair, rules, 10*work)
            book.post(height, models[-1].id, facts)
            mint, split = book.award_block(height, producer, 5000000000, 0, facts)
            upgrade.finish(book, height, votes, permitted)
            return book, mint, split

        with self.assertRaisesRegex(ValueError, "^signals$"):
            settle_private(tuple(zip(effects["invalid_signals"], gains, strict=True)))
        self.assertEqual((parent.committed_root(), parent.leaves, parent.total), initial)
        votes = tuple(zip(effects["signals"], gains, strict=True))
        book, mint, split = settle_private(votes)
        self.assertEqual((mint, split), (5000100000, self.settlement["awards"]["peak"]["split"]))
        for (bit, _), (_, yes, denominator) in zip(effects["landing"], effects["tallies"], strict=True):
            self.assertEqual((book.proposals[bit].yes, book.proposals[bit].total), (yes, denominator))
        self.assertEqual(book.total, opening + 5000100000)
        self.assertEqual(len(book.bounties[bounty].reservation.tags), 2)

        for position, (fact, pair, (raw, _)) in enumerate(zip(
                facts, table.pairs, book.bounties[bounty].reservation.tags, strict=True)):
            commit, author, gain, _ = fact
            prefix = height.to_bytes(8, "little") + position.to_bytes(8, "little")
            self.assertEqual(raw, prefix + commit + author + pair.before.id + pair.after.id + rules)
            self.assertEqual(book.values[22, commit],
                             b"\x02\x00" + prefix + author + gain.to_bytes(8, "little") + b"\x01" + bounty)
        self.assertEqual(book.values[23, height.to_bytes(8, "little")],
                         b"\x01\x00" + bytes.fromhex("0000630000000000") + models[-1].id)
        self.assertNotIn((24, bounty), book.values)
        with self.assertRaisesRegex(ValueError, "bounty closed or full"):
            book.bounties[bounty].tag(book, height, 2, facts[1], table.pairs[1], rules, 10*work)

        unlock = (height+100).to_bytes(8, "little")
        self.assertEqual(int.from_bytes(unlock, "little"), effects["unlock"])
        for account, amount in zip((producer, first, second), (625100000, 2916666667, 1458333333), strict=True):
            self.assertEqual(book.values[17, unlock+account], b"\x01\x00" + amount.to_bytes(16, "little"))

        retry, _, _ = settle_private(votes)
        self.assertEqual((retry.committed_root(), retry.leaves, retry.total),
                         (book.committed_root(), book.leaves, book.total))
        self.assertEqual((parent.committed_root(), parent.leaves, parent.total), initial)

    def test_checked_credit_only_panel_with_pinned_reader_and_historical_roundtrip(self):
        # Two real tiny releases remove one retained, masked slot each.
        blocks = list(TINY.configs)
        layer = TINY.z
        slots = blocks[layer].slots
        slot = slots[-1][0] + 1
        blocks[layer] = replace(blocks[layer], slots=slots+((slot, False), (slot+1, False)))
        models = [Model(TINY.reconfigure(blocks))]
        for index in (slot+1, slot):
            edit = Edit(4, (), RECIPE, Change(RELEASE, layer, index))
            child, _ = edit.apply(models[-1], 0, edit.declaration(0))
            self.assertEqual(models[-1].size - child.size, 785)
            models.append(child)

        historical = exam.Draw(SEED, self.catalogs.fixture)
        old_pair = Comparison(1, historical, models[-1], models[-1], SCORER)
        old_scores, _, old_work = exam.evaluate(historical, models[-1])
        original = ItemTable.build((old_pair,), ((old_scores, old_scores),))
        raw, old_root, old_stats = original.encode(), original.root, original.statistics()

        # Isolated positive-scale credit-only comparison with a
        # family and generated histories from the real executor.
        draw = self.draw((10,), 1, (), SEED)
        pairs = tuple(Comparison(i, draw, before, after, SCORER)
                      for i, (before, after) in enumerate(zip(models[:-1], models[1:], strict=True), 1))
        settings = self.settings | {
            (6, "Floor"): (785, *self.settings[6, "Floor"][1:]),
            (4, "CellsPerTick"): (1, *self.settings[4, "CellsPerTick"][1:]),
        }
        claims = tuple(Accepted(b"", 0, 785, 785, pair.after.id) for pair in pairs)
        resources = Reservations(lambda: Resources(memory=1 << 30), gettempdir())
        with JobExecution.for_test(settings, tokenizer=execution_fixture.tokenizer(), resources=resources) as jobs:
            first = tuple(pairs[0].produce(jobs))
            second = tuple(pairs[1].produce(jobs, previous=(pairs[0], first)))
            data, count, root = execution_fixture.encode_panel(pairs, (first, second))
            expected = 1570, models[-1].size

            with TemporaryFile() as backing:
                backing.write(data)
                backing.flush()
                with mmap(backing.fileno(), 0, access=ACCESS_READ) as mapped, ThreadPoolExecutor(1) as pool:
                    pinned, released = Event(), Event()

                    def hold_reader():
                        with memoryview(mapped) as view:
                            pinned.set()
                            if not released.wait(30):
                                raise AssertionError("policy 1 retry did not release the pinned reader")
                            return bytes(view[:16])

                    worker = pool.submit(hold_reader)
                    try:
                        self.assertTrue(pinned.wait(5))
                        reader = Reader(mapped)
                        unavailable = Reservations(lambda: None, gettempdir())
                        with JobExecution.for_test(settings, resources=unavailable) as unknown:
                            with (patch.object(unknown, "check_endpoint", wraps=unknown.check_endpoint) as check,
                                  self.assertRaisesRegex(Pending, "local memory capacity")):
                                ItemTable.read(reader, pairs, count, root, jobs=unknown)
                            check.assert_not_called()
                        self.assertEqual(reader.pos, 0)
                        table = ItemTable.read(reader, pairs, count, root, jobs=jobs)
                        reader.finish()
                        self.assertEqual(table.commitments[0].after_scores, table.commitments[1].before_scores)
                        for i, pair in enumerate(pairs):
                            stats = node_stats.paired_statistics(pair, table.iter_pair(i), settings)
                            self.assertEqual(tuple(stats[key] for key in DECISION), (0, 0, 785, True, False))
                            self.assertIsNone(table.check_selected(i, range(draw.schedule.rows), jobs=jobs))
                        self.assertEqual(node_stats.admit_prefix(table, claims, models[0].size, 1570, settings),
                                         expected)
                        commitments = table.commitments
                    finally:
                        released.set()
                    self.assertEqual(worker.result(timeout=5), data[:16])

            # Keep the list count and rebuild the root while replacing the final
            # member with a duplicate. Binding fails before any history kernel.
            corrupt, count2, root2 = execution_fixture.encode_panel(pairs, (first, (*second[:-1], second[-2])))
            reader = Reader(corrupt)
            self.assertEqual(count2, count)
            self.assertNotEqual(root2, root)
            with (patch.object(jobs, "check_endpoint", wraps=jobs.check_endpoint) as check,
                  self.assertRaisesRegex(ValueError, "item position")):
                ItemTable.read(reader, pairs, count2, root2, jobs=jobs)
            check.assert_not_called()
            self.assertEqual(reader.pos, 0)
            retry = ItemTable.read(Reader(data), pairs, count, root, jobs=jobs)
            self.assertEqual(retry.commitments, commitments)
            with patch.object(jobs, "scorer", wraps=jobs.scorer) as score:
                for demand in (1569, 1570, 1571):
                    if demand == 1571:
                        with self.assertRaisesRegex(ValueError, "^demand$"):
                            node_stats.admit_prefix(retry, claims, models[0].size, demand, settings)
                    else:
                        self.assertEqual(node_stats.admit_prefix(retry, claims, models[0].size, demand, settings),
                                         expected)
                score.assert_not_called()

        reader = Reader(raw)
        restored = ItemTable.read(reader, (old_pair,), len(original.items), old_root)
        reader.finish()
        self.assertEqual((restored.encode(), restored.root, restored.statistics()), (raw, old_root, old_stats))
        self.assertEqual(exam.evaluate(historical, models[-1])[2], old_work)

    def test_credit_and_prefix_narrowing_and_tally_quota(self):
        for size in (-1, 0, 1, U128-1, U128, U128+1):
            for field in ("after", "minimum"):
                low, child = (size, U128) if field == "minimum" else (0, size)
                with self.subTest(field=field, cells=size):
                    if 0 <= size <= U128:
                        self.assertEqual(credit(low, child), (0, low))
                    else:
                        with self.assertRaisesRegex(ValueError, "size range"):
                            credit(low, child)
            with self.subTest(field="before", cells=size):
                if 0 <= size <= U128:
                    self.assertEqual(prune_gain(size, 0, 0, 1), (1, 0, 0))
                else:
                    with self.assertRaisesRegex(ValueError, "quality gain"):
                        prune_gain(size, 0, 0, 1)

        table, claims = self.arithmetic_prefix(("demand-first", "demand-second-17180"))
        for demand in (0, 1, 2, U64-1, U64, U64+1):
            with self.subTest(demand=demand):
                if demand in (1, 2):
                    self.assertEqual(node_stats.admit_prefix(table, claims, self.model.size, demand)[0], 17180)
                else:
                    stage = "demand width" if demand in (0, U64+1) else "demand"
                    with self.assertRaisesRegex(ValueError, f"^{stage}$"):
                        node_stats.admit_prefix(table, claims, self.model.size, demand)
        for total in (U64-1, U64, U64+1):
            # The reachable score domains cannot produce these gross gains.
            # Inject the widened edit results at the aggregate join.
            injected = ((U64-2, 7), (total-U64+2, 6))
            with self.subTest(aggregate=total), patch.object(node_stats, "admit_edit", side_effect=injected):
                if total <= U64:
                    self.assertEqual(node_stats.admit_prefix(table, claims, 8, U64-1), (total, 6))
                else:
                    with self.assertRaisesRegex(ValueError, "prefix gain width"):
                        node_stats.admit_prefix(table, claims, 8, U64-1)
        self.assertEqual(node_stats.admit_prefix(table, claims, self.model.size, 17180)[0], 17180)

        for family, cap in ((0, 131072), (3, 524288)):
            active = catalog_fixture.roster((family,))
            schedule = outcome.Plan(8192, (0,)*32).schedule(active)
            band, = schedule.bands
            self.assertEqual(band.quota, cap)
            for quota in (1, 2, 3, cap-1, cap, cap+1):
                changed = replace(schedule, rows=1544+quota, bands=(replace(band, quota=quota),))
                with self.subTest(family=family, quota=quota):
                    if 2 <= quota <= cap:
                        self.assertEqual(outcome.score_outcomes(changed, (0, 0), 0, ((quota, 0, 0, 0),)),
                                         ((0, 268435456), 0, True))
                    else:
                        with self.assertRaisesRegex(ValueError, "outcome band quota"):
                            outcome.score_outcomes(changed, (0, 0), 0, ((quota, 0, 0, 0),))
            for field in range(4):
                for value in (-1, 0, 1, cap-1, cap, cap+1):
                    counts = [0]*4
                    counts[field] = value
                    counts[(field+1) % 4] = max(0, cap-value)
                    with self.subTest(family=family, tally=field, count=value):
                        if 0 <= value <= cap:
                            outcome.score_outcomes(schedule, (0, 0), 0, (counts,))
                        else:
                            with self.assertRaisesRegex(ValueError, "outcome verdict counts"):
                                outcome.score_outcomes(schedule, (0, 0), 0, (counts,))
            for length in (0, 1, 2):
                counts = ((0, 0, 0, cap),) * length
                if length == 1:
                    self.assertEqual(outcome.score_outcomes(schedule, (0, 0), 0, counts), ((0, 0), 0, True))
                else:
                    with self.assertRaisesRegex(ValueError, "outcome band count"):
                        outcome.score_outcomes(schedule, (0, 0), 0, counts)
            repeated = replace(schedule, rows=1544+2*cap,
                               bands=(band, replace(band, first=1544+cap)))
            with self.assertRaisesRegex(ValueError, "outcome band order"):
                outcome.score_outcomes(repeated, (0, 0), 0, ((0, 0, 0, cap),)*2)

    def test_credit_only_probes_and_useful_work_are_separate(self):
        zero = self.pair("q3-baseline")
        positive = self.pair("q3-positive-neighbor")
        baseline = tuple(vector_rows(zero, self.recipes["q3-baseline"]))
        neighbor = tuple(vector_rows(positive, self.recipes["q3-positive-neighbor"]))
        measured = node_stats.paired_statistics(zero, iter(baseline))
        positive_d = node_stats.paired_statistics(positive, iter(neighbor))["D"]
        self.assertEqual((measured["D"], measured["se"], positive_d), (0, 0, 8590))
        candidate = replace(zero, before=SimpleNamespace(size=6_000_000),
                            after=SimpleNamespace(size=30_000, id=zero.after.id))
        self.assertEqual(node_stats.admit_edit(candidate, Accepted(b"", 0, 4295, 4295, zero.after.id),
                                               5_531_895, measured), (4295, 30_000))
        band, = zero.draw.schedule.bands
        first_jobs = tuple(row.baseline[0] == F for row in baseline[band.first:band.first+16])
        self.assertEqual(first_jobs, (True,)*12 + (False,)*4)
        self.assertEqual(first_jobs, tuple(row.baseline[0] == F for row in neighbor[band.first:band.first+16]))

        # Two complete simulated windows. The credit-only record occupies
        # the 96th qualifying height in each, followed by a positive-D height.
        work = Work(self.model)
        price = outcome.Price(work, sum(work.panel().values()), work.service(32767), exponent=5)
        registry = catalog_fixture.roster((0,))
        state = outcome.Difficulty(outcome.Plan(1, (0,)*32), 1, 168)
        for first_count, second_count, level in ((95, 96, 0), (96, 95, 0), (96, 96, 1),
                                                (97, 96, 1), (96, 97, 1)):
            with self.subTest(first_window=first_count, second_window=second_count):
                history = tuple(outcome.CheckedHeight(
                    offset+1,
                    (outcome.Observation(0, 0, first_jobs),)
                    if 0 <= offset % 144 < (first_count, second_count)[offset//144] else (),
                ) for offset in range(288))
                self.assertEqual(state.update(registry, 312, history, price).plan.levels[0], level)

        models = tuple(execution_fixture.transitions((token,)) for token in (1, 2, 3))
        credit_only = capacity.ComparisonDelivery(0, fixed_id(1), ())
        improvement = capacity.ComparisonDelivery(positive_d, fixed_id(2), ())
        positions = capacity.delivery_positions(positive.draw)
        self.assertEqual(capacity.useful_delivery(models[0], models[:2], (credit_only,), positions),
                         capacity.Delivery())
        useful = capacity.useful_delivery(models[0], models, (credit_only, improvement), positions)
        self.assertGreater(useful.score, 0)
        self.assertEqual(useful, capacity.useful_delivery(models[1], models[1:], (improvement,), positions))
