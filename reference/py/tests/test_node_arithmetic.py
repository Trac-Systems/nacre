"""Exact arithmetic with independent rational and integer-root oracles."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from fractions import Fraction
from math import ceil, isqrt
from mmap import ACCESS_READ, mmap
from tempfile import TemporaryFile
from threading import Event
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import rewards
from reference.py.nacre_ref.catalog import QUOTAS, View
from reference.py.nacre_ref.consensus import Accepted, Pending, target
from reference.py.nacre_ref.edits import GROWTH_CELLS, RELEASE, Change, Edit, credit, prune_gain
from reference.py.nacre_ref.exam import (Draw, Policy1Draw, Scores, _base_utility, _ceil_ratio, _i64, _paired_result,
                                         _signed_magnitude, _standard_error, _u128, evaluate, paired_test)
from reference.py.nacre_ref.model import TINY, Model
from reference.py.nacre_ref.nbe import H, MAX_U64, MAX_U128, Reader
from reference.py.nacre_ref.node_jobs import JobExecution
from reference.py.nacre_ref.node_stats import admit_edit, admit_prefix, paired_statistics
from reference.py.nacre_ref.outcome import BASE_ROWS, FrozenPlan, Plan, score_outcomes
from reference.py.nacre_ref.parameters import inventory
from reference.py.nacre_ref.scorer import F, SCORER
from reference.py.nacre_ref.verification import Comparison, ItemResult, ItemTable
from reference.py.tests import test_node_pool_draw as draw_vectors
from reference.py.tests import test_node_job_execution as execution
from reference.py.tests.test_edits import RECIPE

SEED = bytes(range(32))
SETTINGS = inventory(active=True)
LOSS_MAX = 128 * 525 * F


def settings_with(**overrides):
    return {key: (overrides.get(key[1], info[0]), *info[1:]) for key, info in SETTINGS.items()}


def verdict_rows(pair, *, bands=None, stored=None):
    """Arithmetic inputs with the real draw coordinates and explicit ties."""
    bands = {} if bands is None else bands
    stored = {} if stored is None else stored
    for pos, ((kind, _, _), ordinal) in enumerate(zip(pair.draw.jobs, pair.draw.ordinals, strict=True)):
        checks = [0] * {9: 1, 15: 1, 16: 2}.get(kind, 0)
        a, b = stored.get(pos, ((0, checks), (0, checks)))
        yield ItemResult(pair.number, pos, kind, ordinal, a, b)
    if isinstance(pair.draw, Policy1Draw):
        for band in pair.draw.schedule.bands:
            w, l, h = bands.get((band.family.id, band.level), (0, 0, 0))
            for i in range(band.quota):
                a = F if w <= i < w + l + h else 0
                b = F if i < w or w + l <= i < w + l + h else 0
                yield ItemResult(pair.number, band.first + i, 25, i, (a, []), (b, []))


def rational_oracle(draw, items):
    source = iter(items)
    before = after = Fraction(0)
    variances = []

    def stratum(n, unit, loss=False, outcome=False):
        nonlocal before, after
        left, right = zip(*[(x.baseline[0], x.child[0]) for x in (next(source) for _ in range(n))])
        if loss:
            left = [-round(Fraction(x, 128)) for x in left]
            right = [-round(Fraction(x, 128)) for x in right]
        if outcome:
            left = [x // F for x in left]
            right = [x // F for x in right]
        before += sum(left) * unit
        after += sum(right) * unit
        deltas = [y - x for x, y in zip(left, right)]
        mean = Fraction(sum(deltas), n)
        variance = (sum(x*x for x in deltas) - n*mean**2) * Fraction(n, n-1) * unit**2
        variances.append(variance)

    for k, n in enumerate(QUOTAS):
        if k < 17:
            stratum(n, Fraction(1, 1000 if k < 7 else 2048), loss=k < 7)
        else:
            for _ in range(n):
                next(source)
    if isinstance(draw, Policy1Draw):
        bands = draw.schedule.bands
        ids = {b.family.id for b in bands}
        family_sizes = {id_: sum(b.quota for b in bands if b.family.id == id_) for id_ in ids}
        for band in bands:
            stratum(band.quota, Fraction(F, 16 * len(ids) * family_sizes[band.family.id]), outcome=True)
    total = sum(map(ceil, variances))
    root = isqrt(total)
    return (round(before), round(after)), root + (root*root != total), variances


class Arithmetic(TestCase):
    @classmethod
    def setUpClass(cls):
        draw_vectors.CatalogAndDraw.setUpClass()
        cls.fixture = draw_vectors.CatalogAndDraw
        cls.model = Model()

    def draw(self, scale=1, families=range(32), *, family=0, level=0, seed=SEED):
        registry = draw_vectors.roster(families)
        raw = draw_vectors.pool3(self.fixture.old_raw, registry)
        pool = H("exam-pool", raw)
        base = self.fixture.load(pool, {**self.fixture.objects, (30, pool): raw}, registry=registry)
        plan = Plan(scale, tuple(level if index == family else 0 for index in range(32)))
        return Policy1Draw.from_view(seed, View(base), FrozenPlan(registry, plan))

    def comparison(self, draw, number=1, before=None, after=None):
        return Comparison(number, draw, self.model if before is None else before,
                          self.model if after is None else after, SCORER)

    def measured(self, pair, **inputs):
        stats = paired_statistics(pair, verdict_rows(pair, **inputs), SETTINGS)
        endpoints, se, variances = rational_oracle(pair.draw, verdict_rows(pair, **inputs))
        self.assertEqual((stats["before"]["U"], stats["after"]["U"], stats["se"]), (*endpoints, se))
        self.assertEqual(stats["D"], endpoints[1] - endpoints[0])
        self.assertEqual(stats["variance"], list(map(ceil, variances[:17])))
        self.assertEqual(stats["threshold"], 4295 + 8*se)
        return stats, variances

    def test_examples_retrieval_and_roster_weights(self):
        examples = (
            (1, 0, 0, 1, 0, 524288, 524288, 4198599, False),
            (1, 0, 0, 12, 0, 6291456, 937875, 7507295, False),
            (1, 0, 0, 13, 0, 6815744, 845389, 6767407, True),
            (4, 0, 0, 32, 0, 4194304, 528433, 4231759, False),
            (4, 0, 0, 33, 0, 4325376, 528175, 4229695, True),
            (128, 0, 5, 51, 8, 352256, 43830, 354935, False),
            (128, 0, 5, 51, 7, 360448, 43412, 351591, True),
            (1, 3, 0, 32, 0, 4194304, 528433, 4231759, False),
            (1, 3, 0, 33, 0, 4325376, 528175, 4229695, True),
        )
        for scale, family, level, w, l, gain, se, threshold, passed in examples:
            with self.subTest(scale=scale, family=family, level=level, wins=w, losses=l):
                pair = self.comparison(self.draw(scale, family=family, level=level))
                counts = {(family, 0): (w, l, 0), (family, level): (w, l, 0)}
                stats, _ = self.measured(pair, bands=counts)
                self.assertEqual((stats["D"], stats["se"], stats["threshold"], stats["quality_pass"],
                                  stats["guards_pass"]), (gain, se, threshold, passed, True))
        pair = self.comparison(self.draw())
        stats, _ = self.measured(pair, bands={(i, 0): (8 if i == 3 else 2, 0, 0) for i in range(32)})
        self.assertEqual((stats["D"], stats["se"], stats["threshold"]), (33554432, 4003553, 32032719))
        for families in ((3,), (0,), range(32), (0, 3, 15)):
            pair = self.comparison(self.draw(families=families))
            # The exact weight of a perfect family, and then of the whole roster.
            band = pair.draw.schedule.bands[0]
            stats, _ = self.measured(pair, bands={(band.family.id, 0): (band.quota, 0, 0)})
            self.assertEqual((stats["D"], stats["se"]), (round(Fraction(F, 16 * len(families))), 0))
            counts = {(b.family.id, b.level): (0, 0, b.quota) for b in pair.draw.schedule.bands}
            stats, _ = self.measured(pair, bands=counts)
            self.assertEqual((stats["after"]["U"], stats["before"]["U"], stats["se"]), (F//16, F//16, 0))

    def test_rounding_telescope_and_stratum_ceiling(self):
        first_graded = sum(QUOTAS[:7])
        base = self.comparison(self.draw(0))
        for half in (-3, -1, 1, 3):
            for neighbor in (-1, 0, 1):
                # The smallest representable step in the combined numerator is eight.
                target = half*1024000 + 8*neighbor
                loss = (-target//8 * pow(256, -1, 125)) % 125
                while target + 2048*loss < 0:
                    loss += 125
                graded = (target + 2048*loss)//1000
                self.assertEqual(-2048*loss + 1000*graded, target)
                stored = {0: ((128*loss, []), (128*loss, [])),
                          first_graded: ((graded, []), (graded, []))}
                with self.subTest(half=half, neighbor=neighbor):
                    stats, _ = self.measured(base, stored=stored)
                    self.assertEqual(stats["before"]["U"], round(Fraction(target, 2048000)))
        for half in (64, 192, 320):
            for value in (half-1, half, half+1):
                stats, _ = self.measured(base, stored={0: ((value, []), (0, []))})
                self.assertEqual(stats["before"]["L"], -round(Fraction(value, 128)))
        zero = self.comparison(self.draw(families=(0, 1, 2)))
        stats, _ = self.measured(zero, stored={first_graded: ((512, []), (512, []))}, bands={(0, 0): (0, 0, 1)})
        self.assertEqual(stats["before"]["U"], 5592406)

        draw = self.draw(families=(0, 1))
        def between(left, right, chosen=draw):
            return self.measured(self.comparison(chosen),
                                 stored={first_graded: ((left, []), (right, []))},
                                 bands={(0, 0): (0, 0, 1)})[0]
        ab, bc, ac = between(0, 1024), between(1024, 2048), between(0, 2048)
        self.assertEqual(ab["after"]["U"], bc["before"]["U"])
        self.assertEqual(ab["D"] + bc["D"], ac["D"])
        changed = self.draw(families=(0, 1), seed=bytes(32))
        rows = [(0, [0] * {9: 1, 15: 1, 16: 2}.get(k, 0)) for k, _, _ in changed.jobs]
        with self.assertRaisesRegex(ValueError, "changed-draw"):
            paired_test(Scores(draw.id, self.model.id, rows), Scores(changed.id, self.model.id, rows))

        # Five tiny positive fractional variances sum to less than one tick squared.
        stored = {sum(QUOTAS[:k]): ((0, []), (128 if k < 7 else 1, [])) for k in (0, 1, 2, 7, 8)}
        stats, exact = self.measured(base, stored=stored)
        self.assertEqual((sum(stats["variance"]), ceil(sum(exact)), stats["se"]), (5, 1, 3))

    def test_each_stored_veto_and_band_veto_independent_of_quality(self):
        draw = self.draw(4, (0, 3), family=3, level=1)
        pair = self.comparison(draw)
        offsets = [sum(QUOTAS[:kind]) for kind in range(25)]
        cases = []
        for kind, quota in enumerate(QUOTAS):
            checks = [0] * {9: 1, 15: 1, 16: 2}.get(kind, 0)
            margin = 42949673 if kind < 7 else 21474836 if kind < 17 else 0
            for adjustment in (-1, 0, 1):
                if kind < 17:
                    factor = 128 if kind < 7 else 1
                    # Set the entire stratum exactly one tick on either side.
                    entries = {}
                    for i in range(quota):
                        value = (margin + (adjustment if i == 0 else 0))*factor
                        a, b = (0, value) if kind < 7 else (value, 0)
                        entries[offsets[kind]+i] = (a, checks), (b, checks)
                    result = self.measured(pair, stored=entries, bands={(0, 0): (64, 0, 0)})[0]
                    self.assertEqual(result["guards_pass"], adjustment <= 0, (kind, adjustment))
                    self.assertTrue(result["quality_pass"])
                    if adjustment == 1:
                        cases.append(entries)
            if kind >= 17:
                cases.append({offsets[kind]: ((F, []), (0, []))})
            for col in range(len(checks)):
                a = checks.copy()
                a[col] = 1 if kind == 9 else F
                cases.append({offsets[kind]: ((0, a), (0, checks))})
        for entries in cases:
            stats = self.measured(pair, stored=entries, bands={(0, 0): (64, 0, 0)})[0]
            self.assertTrue(stats["quality_pass"])
            self.assertEqual(sum(not guard["passed"] for guard in stats["guards"]), 1)
            self.assertFalse(stats["guards_pass"])

        for n, draw in ((16, self.draw(1, (0, 3))), (64, self.draw(4, (0, 3), family=3, level=1))):
            pair = self.comparison(draw)
            for loss in (0, 1, 2):
                stats = self.measured(pair, bands={(0, 0): (0, loss, 0), (3, 0): (16, 0, 0)})[0]
                self.assertEqual(stats["outcome_guards_pass"], 64*loss <= n)
        for wins in (0, 1, 2):
            stats = self.measured(self.comparison(self.draw(4, (0, 3))),
                                  bands={(0, 0): (wins, 2, 0), (3, 0): (64, 0, 0)})[0]
            self.assertEqual(stats["guards_pass"], wins >= 1)

        # Merge regressions on shared diagnostic rows, then veto every old column and one band.
        combined = {}
        for entries in cases:
            for pos, (a, b) in entries.items():
                if pos in combined:
                    old_a, old_b = combined[pos]
                    a = max(a[0], old_a[0]), list(map(max, a[1], old_a[1]))
                    b = max(b[0], old_b[0]), list(map(max, b[1], old_b[1]))
                combined[pos] = a, b
        stats = self.measured(self.comparison(self.draw(4, (0, 3))), stored=combined,
                              bands={(0, 0): (64, 0, 0), (3, 0): (0, 5, 0)})[0]
        self.assertFalse(any(g["passed"] for g in stats["guards"]))
        self.assertFalse(stats["outcome_guards_pass"])
        self.assertTrue(stats["quality_pass"])

    def test_row_count_coordinates_and_score_boundaries(self):
        pair = self.comparison(self.draw(families=(0, 3)))
        rows = list(verdict_rows(pair))
        clean = paired_statistics(pair, iter(rows))
        for position in (0, BASE_ROWS-1, BASE_ROWS, len(rows)-1):
            for field in ("position", "kind", "ordinal", "comparison"):
                item = rows[position]
                center = getattr(item, field)
                for value in (center-1, center, center+1):
                    attempted = rows[:]
                    attempted[position] = replace(item, **{field: value})
                    if value == center:
                        self.assertEqual(paired_statistics(pair, iter(attempted)), clean)
                    else:
                        stage = "statistics comparison" if field == "comparison" else "statistics row order"
                        with self.assertRaisesRegex(ValueError, stage):
                            paired_statistics(pair, iter(attempted))
        for attempted, stage in ((rows[:-1], "statistics row count"),
                                 (rows + rows[-1:], "statistics row count"),
                                 (rows[:BASE_ROWS] + rows[BASE_ROWS+1:BASE_ROWS+2] + rows[BASE_ROWS+1:],
                                  "statistics row order")):
            with self.assertRaisesRegex(ValueError, stage):
                paired_statistics(pair, iter(attempted))
            self.assertEqual(paired_statistics(pair, iter(rows)), clean)

        for kind in (0, 7, 9, 15, 16, 17, 25):
            pos = next(i for i, row in enumerate(rows) if row.kind == kind)
            item = rows[pos]
            cap = LOSS_MAX if kind < 7 else F
            for field in ("baseline", "child"):
                for value in (-1, 0, 1, cap-1, cap, cap+1):
                    checks = getattr(item, field)[1]
                    changed = replace(item, **{field: (value, checks)})
                    attempted = (*rows[:pos], changed, *rows[pos+1:])
                    valid = value in (0, F) if kind >= 17 else 0 <= value <= cap
                    if valid:
                        paired_statistics(pair, iter(attempted))
                    else:
                        with self.assertRaisesRegex(ValueError, "invalid encoding"):
                            paired_statistics(pair, iter(attempted))
                count = len(getattr(item, field)[1])
                for width in (count-1, count, count+1):
                    if width < 0:
                        continue
                    changed = replace(item, **{field: (0, [0]*width)})
                    attempted = (*rows[:pos], changed, *rows[pos+1:])
                    if width == count:
                        self.assertEqual(paired_statistics(pair, iter(attempted)), clean)
                    else:
                        with self.assertRaisesRegex(ValueError, "check count"):
                            paired_statistics(pair, iter(attempted))
                for col in range(count):
                    for value in (-1, 0, 1, F-1, F, F+1):
                        checks = [0]*count
                        checks[col] = value
                        changed = replace(item, **{field: (0, checks)})
                        attempted = (*rows[:pos], changed, *rows[pos+1:])
                        if value in (0, F) or (kind == 9 and 0 <= value <= F):
                            paired_statistics(pair, iter(attempted))
                        else:
                            with self.assertRaisesRegex(ValueError, "invalid encoding"):
                                paired_statistics(pair, iter(attempted))
        self.assertEqual(paired_statistics(pair, iter(rows)), clean)

    def test_checked_intermediates_and_tally_boundaries(self):
        for fn, lower, upper in ((_u128, 0, MAX_U128), (_signed_magnitude, -MAX_U128, MAX_U128),
                                 (_i64, -(1 << 63), (1 << 63)-1)):
            for center in (lower, upper):
                for value in (center-1, center, center+1):
                    if lower <= value <= upper:
                        self.assertEqual(fn(value, "width injection"), value)
                    else:
                        with self.assertRaisesRegex(ValueError, "width injection"):
                            fn(value, "width injection")
        for numerator in (-1, 0, 1, MAX_U128-1, MAX_U128, MAX_U128+1):
            if 0 <= numerator <= MAX_U128:
                self.assertEqual(_ceil_ratio(numerator, 7), ceil(Fraction(numerator, 7)))
            else:
                with self.assertRaisesRegex(ValueError, "variance numerator"):
                    _ceil_ratio(numerator, 7)
        for divisor in (0, 1, 2, MAX_U128-1, MAX_U128, MAX_U128+1):
            if 1 <= divisor <= MAX_U128:
                self.assertEqual(_ceil_ratio(MAX_U128, divisor), ceil(Fraction(MAX_U128, divisor)))
            else:
                with self.assertRaisesRegex(ValueError, "variance divisor"):
                    _ceil_ratio(MAX_U128, divisor)
        for numerator in (6, 7, 8, 13, 14, 15):
            self.assertEqual(_ceil_ratio(numerator, 7), ceil(Fraction(numerator, 7)))
        for factor, stage in ((2048, "loss utility product"), (1000, "behavior utility product")):
            limit = MAX_U128//factor
            for value in (limit-1, limit, limit+1):
                args = (value, 0) if factor == 2048 else (0, value)
                if value <= limit:
                    self.assertEqual(_base_utility(*args), factor*value)
                else:
                    with self.assertRaisesRegex(ValueError, stage):
                        _base_utility(*args)
        for exact in (MAX_U128-15, MAX_U128-7, MAX_U128+1):
            # Eight is the smallest reachable difference between utility numerators.
            loss = (exact//8 * pow(256, -1, 125)) % 125
            behavior = (exact-2048*loss)//1000
            self.assertEqual(2048*loss + 1000*behavior, exact)
            if exact <= MAX_U128:
                self.assertEqual(_base_utility(loss, behavior), exact)
            else:
                with self.assertRaisesRegex(ValueError, "stored utility sum"):
                    _base_utility(loss, behavior)
        for center in (0, 1, 7, 2**64-1):
            for value in (center*center-1, center*center, center*center+1):
                if 0 <= value <= MAX_U64**2:
                    self.assertEqual(_standard_error(value), isqrt(value) + (isqrt(value)**2 != value))
                else:
                    stage = "variance sum" if value < 0 else "outcome standard error width"
                    with self.assertRaisesRegex(ValueError, stage):
                        _standard_error(value)

        active = draw_vectors.roster((0, 3))
        base = Plan.initial(active).schedule(active)
        cap = (2048*525000 + 1000*512)*F
        for side in range(2):
            for value in (-cap-1, -cap, -cap+1, cap-1, cap, cap+1):
                inputs = (value, 0) if side == 0 else (0, value)
                if abs(value) <= cap:
                    expected = tuple(round(Fraction(x, 2048000)) for x in inputs)
                    self.assertEqual(score_outcomes(base, inputs, 0, ())[0], expected)
                else:
                    with self.assertRaisesRegex(ValueError, "stored numerator"):
                        score_outcomes(base, inputs, 0, ())
        for variance in (-1, 0, 1, MAX_U128-1, MAX_U128, MAX_U128+1):
            if variance in (0, 1):
                self.assertEqual(score_outcomes(base, (0, 0), variance, ())[1], variance)
            else:
                stage = "old variance" if variance < 0 or variance > MAX_U128 else "outcome standard error width"
                with self.assertRaisesRegex(ValueError, stage):
                    score_outcomes(base, (0, 0), variance, ())

        for family in (0, 3):
            registry = draw_vectors.roster((family,))
            schedule = Plan(8192, (0,)*32).schedule(registry)
            band, = schedule.bands
            n = band.quota
            for quota in (1, 2, 3, n-1, n, n+1):
                changed = replace(schedule, bands=(replace(band, quota=quota),), rows=BASE_ROWS+quota)
                if 2 <= quota <= n:
                    self.assertEqual(score_outcomes(changed, (0, 0), 0, ((quota, 0, 0, 0),)),
                                     ((0, F//16), 0, True))
                else:
                    with self.assertRaisesRegex(ValueError, "outcome band quota"):
                        score_outcomes(changed, (0, 0), 0, ((quota, 0, 0, 0),))
            for field in range(4):
                for value in (-1, 0, 1, n-1, n, n+1):
                    count = [0]*4
                    count[field], count[(field+1) % 4] = value, max(0, n-value)
                    if 0 <= value <= n:
                        score_outcomes(schedule, (0, 0), 0, iter((tuple(count),)))
                    else:
                        with self.assertRaisesRegex(ValueError, "outcome verdict counts"):
                            score_outcomes(schedule, (0, 0), 0, (tuple(count),))
            for amount in (n-1, n, n+1):
                count = (1, 0, 0, amount-1 if amount <= n else n)
                if amount == n:
                    score_outcomes(schedule, (0, 0), 0, (count,))
                else:
                    with self.assertRaisesRegex(ValueError, "outcome verdict quota"):
                        score_outcomes(schedule, (0, 0), 0, (count,))
            count = (1, 0, 0, n-1)
            added = score_outcomes(schedule, (0, 0), 0, (count,))[1]**2
            for total in (MAX_U128-1, MAX_U128, MAX_U128+1):
                stage = "variance sum" if total > MAX_U128 else "outcome standard error width"
                with self.assertRaisesRegex(ValueError, stage):
                    score_outcomes(schedule, (0, 0), total-added, (count,))
            for counts in ((), ((0, 0, 0),), ((0, 0, 0),)*2):
                if len(counts) == 1:
                    self.assertEqual(score_outcomes(schedule, (0, 0), 0, iter(counts)), ((0, 0), 0, True))
                else:
                    with self.assertRaisesRegex(ValueError, "outcome band count"):
                        score_outcomes(schedule, (0, 0), 0, iter(counts))
            for offset in (-1, 0, 1):
                altered = replace(schedule, bands=(replace(band, first=band.first+offset),))
                if offset == 0:
                    score_outcomes(altered, (0, 0), 0, ((0, 0, 0),))
                else:
                    with self.assertRaisesRegex(ValueError, "outcome band order"):
                        score_outcomes(altered, (0, 0), 0, ((0, 0, 0),))
            repeated = replace(schedule, bands=(band, replace(band, first=BASE_ROWS+n)), rows=BASE_ROWS+2*n)
            with self.assertRaisesRegex(ValueError, "outcome band order"):
                score_outcomes(repeated, (0, 0), 0, ((0, 0, 0),)*2)

        for field, values in (("Floor", (0, 1, 2, F-1, F, F+1)), ("ZScore", (7, 8, 9))):
            for value in values:
                settings = settings_with(**{field: value})
                if (field == "Floor" and 1 <= value <= F) or (field == "ZScore" and value == 8):
                    result = _paired_result((0, 4300), MAX_U64, True, settings)
                    self.assertEqual(result["threshold"], settings[6, "Floor"][0] + 8*MAX_U64)
                else:
                    with self.assertRaisesRegex(ValueError, "gain threshold settings"):
                        _paired_result((0, 4300), 2, True, settings)
        for edge in (-(1 << 63), (1 << 63)-1):
            for value in (edge-1, edge, edge+1):
                if -(1 << 63) <= value < 1 << 63:
                    self.assertEqual(_paired_result((0, value), 2, True, SETTINGS)["D"], value)
                else:
                    with self.assertRaisesRegex(ValueError, "quality gain width"):
                        _paired_result((0, value), 2, True, SETTINGS)
        pair = self.comparison(self.draw(0))
        for field in ("LossMargin", "GradedMargin", "StrictMargin"):
            for value in (-1, 0, 1, F-1, F, F+1):
                overridden = settings_with(**{field: value})
                if 0 <= value <= F:
                    self.assertTrue(paired_statistics(pair, verdict_rows(pair), overridden)["guards_pass"])
                else:
                    with self.assertRaisesRegex(ValueError, "guard margin"):
                        paired_statistics(pair, verdict_rows(pair), overridden)

    def test_credit_widths_and_historical_low_water_mark(self):
        for field in range(3):
            for value in (-1, 0, 1, MAX_U128-1, MAX_U128, MAX_U128+1):
                sizes = [MAX_U128, MAX_U128, 0]
                sizes[field] = value
                if 0 <= value <= MAX_U128:
                    try:
                        result = prune_gain(*sizes, 1)
                    except ValueError as error:
                        saved = max(0, sizes[2] - sizes[1])
                        if str(error) == "growth charge":
                            # Growth wider than u128 in K's exact terms, beyond the 2^75 manifest bound.
                            self.assertGreater((sizes[1] - sizes[0]) * GROWTH_CELLS, MAX_U128)
                        else:
                            self.assertGreater(saved//1281, MAX_U64)
                            self.assertEqual(str(error), "prune credit")
                    else:
                        self.assertEqual(result, (1, 0, min(sizes[1:])))
                else:
                    with self.assertRaisesRegex(ValueError, "quality gain" if field == 0 else "size range"):
                        prune_gain(*sizes, 1)
        for divisor in (0, 1, 2, F-1, F, F+1):
            if 1 <= divisor <= F:
                self.assertEqual(credit(F+1, 0, divisor), ((F+1)//divisor, 0))
            else:
                with self.assertRaisesRegex(ValueError, "cells per tick"):
                    credit(F+1, 0, divisor)
        for saved, ticks in ((785, 0), (1280, 0), (1281, 1), (1282, 1), (786945, 614), (5508615, 4300)):
            self.assertEqual(credit(5550000, 5550000-saved), (ticks, 5550000-saved))
        for value in (MAX_U64-1, MAX_U64, MAX_U64+1):
            if value <= MAX_U64:
                self.assertEqual(credit(value, 0, 1), (value, 0))
                self.assertEqual(prune_gain(1, 0, value-1, 1, 1), (value, value-1, 0))
            else:
                with self.assertRaisesRegex(ValueError, "prune credit"):
                    credit(value, 0, 1)
                with self.assertRaisesRegex(ValueError, "gross gain"):
                    prune_gain(1, 0, value-1, 1, 1)
        for quality in (-(1 << 63)-1, -(1 << 63), -(1 << 63)+1, -1, 0, 1,
                        (1 << 63)-2, (1 << 63)-1, 1 << 63):
            if 0 <= quality < 1 << 63:
                self.assertEqual(prune_gain(2, 1, 2, quality, 1), (quality+1, 1, 1))
            else:
                with self.assertRaisesRegex(ValueError, "quality gain"):
                    prune_gain(2, 1, 2, quality, 1)

        # Growth pays K = ceil(added / 5124) below GrowthCells: 25620 and 29463 cells.
        before = low = 100*1281
        for size, ticks, charge, record in ((120, 0, 5, 100), (100, 0, 0, 100), (97, 3, 0, 97), (120, 0, 6, 97),
                                            (97, 0, 0, 97)):
            after = size*1281
            gain, measured, low = prune_gain(before, after, low, 4295)
            self.assertEqual((gain, measured, low), (4295+ticks-charge, ticks, record*1281))
            before = after
        self.assertEqual(prune_gain(120*1281, 97*1281, 100*1281, 4295), (4298, 3, 97*1281))
        self.assertEqual(prune_gain(100*1281, 100*1281-1, 100*1281, 4295), (4295, 0, 100*1281-1))

    def test_credited_decision_and_live_aggregate(self):
        draw = self.draw(0)
        pair = self.comparison(draw)
        graded = sum(QUOTAS[:7])
        per_row = 4300*2048 // QUOTAS[7]
        stored = {graded+i: ((0, []), (per_row + (2048 if i == 0 else -2048 if i == 1 else 0), []))
                  for i in range(QUOTAS[7])}
        stats, _ = self.measured(pair, stored=stored)
        self.assertEqual((stats["D"], stats["se"], stats["threshold"], stats["quality_pass"]),
                         (4300, 2, 4311, False))
        # Widened arithmetic injection for sizes. The real release is exercised below.
        pair = replace(pair, before=SimpleNamespace(size=50000), after=SimpleNamespace(size=30000, id=bytes(32)))
        for c in (10, 11, 12):
            accepted = Accepted(b"", 4300, c, 4300+c, pair.after.id)
            minimum = pair.after.size + c*1281
            if c < 11:
                with self.assertRaisesRegex(ValueError, "^quality$"):
                    admit_edit(pair, accepted, minimum, stats)
            else:
                self.assertEqual(admit_edit(pair, accepted, minimum, stats), (4300+c, pair.after.size))
                for field in ("gain", "credit", "quality"):
                    for diff in (-1, 0, 1):
                        claim = replace(accepted, **{field: getattr(accepted, field) + diff})
                        if diff == 0:
                            self.assertEqual(admit_edit(pair, claim, minimum, stats), (4300+c, pair.after.size))
                        else:
                            stage = "^quality$" if field == "quality" else "gain and credit"
                            with self.assertRaisesRegex(ValueError, stage):
                                admit_edit(pair, claim, minimum, stats)
                with self.assertRaisesRegex(ValueError, "prefix model"):
                    admit_edit(pair, replace(accepted, after=SEED), minimum, stats)
                with self.assertRaisesRegex(ValueError, "^quality$"):
                    admit_edit(pair, accepted, minimum, dict(stats, guards_pass=False))

        for reduction in (-1, 0, 1):
            for minimum_delta in (0, 1):
                size = pair.after.size
                actual = replace(pair, before=SimpleNamespace(size=size+reduction))
                claim = Accepted(b"", 0, minimum_delta, minimum_delta, actual.after.id)
                zero = dict(stats, D=0, threshold=1)
                if reduction > 0 and minimum_delta > 0:
                    self.assertEqual(admit_edit(actual, claim, size+minimum_delta, zero, cells_per_tick=1), (1, size))
                else:
                    with self.assertRaisesRegex(ValueError, "quality gain"):
                        admit_edit(actual, claim, size+minimum_delta, zero, cells_per_tick=1)
        for d in (-1, 0, 1):
            claim = Accepted(b"", d, 5000, 5000+d, pair.after.id)
            if d >= 0:
                self.assertEqual(admit_edit(pair, claim, 35000, dict(stats, D=d), cells_per_tick=1),
                                 (5000+d, 30000))
            else:
                with self.assertRaisesRegex(ValueError, "quality gain"):
                    admit_edit(pair, claim, 35000, dict(stats, D=d), cells_per_tick=1)
        for c in (4310, 4311, 4312):
            claim = Accepted(b"", 0, c, c, pair.after.id)
            if c >= 4311:
                self.assertEqual(admit_edit(pair, claim, 30000+c, dict(stats, D=0), cells_per_tick=1), (c, 30000))
            else:
                with self.assertRaisesRegex(ValueError, "^quality$"):
                    admit_edit(pair, claim, 30000+c, dict(stats, D=0), cells_per_tick=1)

        pair = self.comparison(draw)
        pairs = pair, replace(pair, number=2)
        delta = 8590*2048 // QUOTAS[7]
        columns = (
            {graded+i: ((0, []), (delta, [])) for i in range(QUOTAS[7])},
            {graded+i: ((delta, []), (2*delta, [])) for i in range(QUOTAS[7])},
        )
        table = SimpleNamespace(pairs=pairs, iter_pair=lambda i: verdict_rows(pairs[i], stored=columns[i]))
        claim = Accepted(b"", 8590, 0, 8590, pair.after.id)
        for demand in (17179, 17180, 17181):
            if demand <= 17180:
                self.assertEqual(admit_prefix(table, (claim, claim), self.model.size, demand), (17180, self.model.size))
            else:
                with self.assertRaisesRegex(ValueError, "^demand$"):
                    admit_prefix(table, (claim, claim), self.model.size, demand)
        for height, demand in ((18, 17180), (36, 8590), (54, 4295), (72, 4295)):
            retries = (height-1)//18
            self.assertEqual(target((0,), 17180, retries, SETTINGS), demand)
            self.assertEqual(admit_prefix(table, (claim, claim), self.model.size, demand)[0], 17180)
        # A checked win between anchor and parent removes the drought discount.
        self.assertEqual(target((0, 30), 17180, 0, SETTINGS), 17180)
        self.assertEqual(target((0, 30), 8590, 0, SETTINGS), 8590)
        for count in (1, 2, 3):
            if count == 2:
                self.assertEqual(admit_prefix(table, (claim,)*count, self.model.size, 17180)[0], 17180)
            else:
                with self.assertRaisesRegex(ValueError, "regular prefix count"):
                    admit_prefix(table, (claim,)*count, self.model.size, 17180)
        for demand in (0, 1, 2, MAX_U64-1, MAX_U64, MAX_U64+1):
            if demand <= 17180 and demand > 0:
                self.assertEqual(admit_prefix(table, (claim, claim), self.model.size, demand)[0], 17180)
            else:
                stage = "demand width" if not 0 < demand <= MAX_U64 else "^demand$"
                with self.assertRaisesRegex(ValueError, stage):
                    admit_prefix(table, (claim, claim), self.model.size, demand)
        # Inject widened measured gains to target the aggregate narrowing, not edit arithmetic.
        for total in (MAX_U64-1, MAX_U64, MAX_U64+1):
            with patch("reference.py.nacre_ref.node_stats.admit_edit", side_effect=((MAX_U64-2, 5), (total-MAX_U64+2, 3))):
                if total <= MAX_U64:
                    self.assertEqual(admit_prefix(table, (claim, claim), 9, MAX_U64-1), (total, 3))
                else:
                    with self.assertRaisesRegex(ValueError, "prefix gain width"):
                        admit_prefix(table, (claim, claim), 9, MAX_U64-1)

    def test_retrieval_then_loss_separate_thresholds_and_peak_award(self):
        pair = self.comparison(self.draw())
        second = replace(pair, number=2)
        loss = 2162688
        original = {pos: ((128*loss, []), (128*loss, [])) for pos in range(sum(QUOTAS[:7]))}
        improved = {pos: ((128*loss, []), (0, [])) for pos in original}
        for wins in (32, 33, 34):
            pairs = pair, second
            def rows(index):
                if index == 0:
                    return verdict_rows(pair, bands={(3, 0): (wins, 0, 0)}, stored=original)
                return verdict_rows(second, bands={(3, 0): (0, 0, wins)}, stored=improved)

            first_gain = wins*131072
            table = SimpleNamespace(pairs=pairs, iter_pair=rows)
            claims = (Accepted(b"", first_gain, 0, first_gain, pair.after.id),
                      Accepted(b"", loss, 0, loss, second.after.id))
            if wins == 32:
                with self.assertRaisesRegex(ValueError, "^quality$"):
                    admit_prefix(table, claims, self.model.size, 17180)
            else:
                self.assertEqual(admit_prefix(table, claims, self.model.size, 17180)[0], first_gain+loss)
                if wins == 33:
                    producer, authors, _ = rewards.block_awards(5_000_000_000, 0)
                    self.assertEqual(producer, 625100000)
                    self.assertEqual(rewards.apportion(authors, (first_gain, loss))["pay"], [2916666667, 1458333333])
        self.assertEqual(rewards.apportion(3, (loss, loss))["pay"], [2, 1])
        # A provisional omission resets both the prefix number and the baseline.
        omitted = (Accepted(b"", loss, 0, loss, pair.after.id),)
        rebuilt = SimpleNamespace(pairs=(pair,), iter_pair=lambda _: verdict_rows(pair, stored=improved))
        self.assertEqual(admit_prefix(rebuilt, omitted, self.model.size, 17180)[0], loss)

    def test_real_release_mixed_history_and_atomic_pinned_retry(self):
        # One physical allocation changes the low-water mark on each real prefix.
        blocks = list(TINY.configs)
        layer = TINY.z
        slots = blocks[layer].slots
        a = slots[-1][0]+1
        blocks[layer] = replace(blocks[layer], slots=slots+((a, False), (a+1, False)))
        before = Model(TINY.reconfigure(blocks))
        models = [before]
        for slot in (a+1, a):
            release = Edit(4, (), RECIPE, Change(RELEASE, layer, slot))
            child, _ = release.apply(models[-1], 0, release.declaration(0))
            self.assertEqual(models[-1].size-child.size, 785)
            models.append(child)

        legacy = Draw(SEED, self.fixture.fixture)
        legacy_pair = self.comparison(legacy, before=models[-1], after=models[-1])
        scores, _, old_work = evaluate(legacy, models[-1])
        old = ItemTable.build((legacy_pair,), ((scores, scores),))
        encoded = old.encode()

        active = self.draw(families=(10,))
        pairs = tuple(self.comparison(active, j, x, y) for j, (x, y) in enumerate(zip(models, models[1:]), 1))
        params = settings_with(Floor=785, CellsPerTick=1)
        with JobExecution.for_test(params, tokenizer=execution.tokenizer(), reserve=execution.admitted) as jobs:
            first = tuple(pairs[0].produce(jobs))
            second = tuple(pairs[1].produce(jobs, previous=(pairs[0], first)))
            payload, count, root = execution.encode_panel(pairs, (first, second))
            claims = tuple(Accepted(b"", 0, 785, 785, p.after.id) for p in pairs)
            with TemporaryFile() as backing:
                backing.write(payload)
                backing.flush()
                with mmap(backing.fileno(), 0, access=ACCESS_READ) as mapped, ThreadPoolExecutor(1) as pool:
                    pinned, released = Event(), Event()

                    def hold_snapshot():
                        with memoryview(mapped) as view:
                            pinned.set()
                            if not released.wait(20):
                                raise AssertionError("waiting for pinned-reader release")
                            return bytes(view[:16])

                    reader = Reader(mapped)
                    with JobExecution.for_test(params, reserve=None) as unknown:
                        with patch.object(unknown, "check_endpoint", wraps=unknown.check_endpoint) as check:
                            with self.assertRaisesRegex(Pending, "unknown local capacity for panel"):
                                ItemTable.read(reader, pairs, count, root, jobs=unknown)
                            check.assert_not_called()
                        self.assertEqual(reader.pos, 0)

                    worker = pool.submit(hold_snapshot)
                    try:
                        self.assertTrue(pinned.wait(5))
                        table = ItemTable.read(reader, pairs, count, root, jobs=jobs)
                        reader.finish()
                        self.assertEqual(table.commitments[0].after_scores, table.commitments[1].before_scores)
                        # The statistics do not execute either endpoint a second time.
                        with patch.object(jobs, "scorer", wraps=jobs.scorer) as score:
                            for demand in (1569, 1570, 1571):
                                if demand <= 1570:
                                    self.assertEqual(admit_prefix(table, claims, before.size, demand, params),
                                                     (1570, models[-1].size))
                                else:
                                    with self.assertRaisesRegex(ValueError, "^demand$"):
                                        admit_prefix(table, claims, before.size, demand, params)
                            score.assert_not_called()
                        for index in range(2):
                            self.assertIsNone(table.check_selected(index, range(active.schedule.rows), jobs=jobs))
                    finally:
                        released.set()
                    self.assertEqual(worker.result(timeout=5), payload[:16])

            # Rebind the outer root after duplicating a valid row into the last slot.
            bad, bad_count, bad_root = execution.encode_panel(pairs, (first, (*second[:-1], second[-2])))
            reader = Reader(bad)
            with patch.object(jobs, "check_endpoint", wraps=jobs.check_endpoint) as check:
                with self.assertRaisesRegex(ValueError, "item position"):
                    ItemTable.read(reader, pairs, bad_count, bad_root, jobs=jobs)
                self.assertEqual(reader.pos, 0)
                check.assert_not_called()
            retry = ItemTable.read(Reader(payload), pairs, count, root, jobs=jobs)
            self.assertEqual(retry.commitments, table.commitments)
            self.assertEqual(admit_prefix(retry, claims, before.size, 1570, params), (1570, models[-1].size))

        restored = ItemTable.read(Reader(encoded), (legacy_pair,), len(old.items), old.root)
        self.assertEqual((restored.encode(), restored.root, restored.statistics()), (encoded, old.root, old.statistics()))
        self.assertEqual(restored.statistics()[0]["D"], 0)
        self.assertEqual(evaluate(legacy, models[-1])[2], old_work)
