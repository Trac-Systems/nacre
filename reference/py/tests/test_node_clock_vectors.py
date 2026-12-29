"""Clock and reversal vectors on isolated checked histories."""
from dataclasses import replace
from functools import cache
from json import loads
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import capacity, consensus, outcome, replay, trials
from reference.py.nacre_ref.model import EMBED, HEAD, NORM, PRODUCTION, TINY, Model
from reference.py.nacre_ref.nbe import MAX_U64
from reference.py.nacre_ref.scorer import Work
from reference.py.tests import test_capacity as delivery_fixture
from reference.py.tests import test_node_job_execution as job_fixture
from reference.py.tests import test_outcome as rule_fixture
from reference.py.tests import test_verification as branch_fixture


DATA = Path(__file__).resolve().parents[2] / "traces-node" / "clock" / "clock.json"
VECTORS = loads(DATA.read_text())
SHADOW = VECTORS["shadow"]
ZERO = (0,) * 32
BASE_PRICE = 131437182843904
SERVICE = 16339945549728
PARENT = capacity.ParentDelivery(BASE_PRICE, SERVICE, 197897824)


def levels(ids):
    return tuple(int(i in ids) for i in range(32))


def verdicts(passes):
    return (True,) * passes + (False,) * (16 - passes)


def observed(family, level=0, passes=12):
    return outcome.Observation(family, level, verdicts(passes))


def checked(first, last, baseline=()):
    return tuple(outcome.CheckedHeight(height, baseline) for height in range(first, last + 1))


@cache
def price(exponent, profile=PRODUCTION):
    work = Work(Model(profile))
    return outcome.Price(work, sum(work.panel().values()), work.service(32767), exponent=exponent)


def shadow_inputs():
    rows = []
    useful = {}
    paid = SHADOW["matrix"]
    recovery_start, recovery_end = SHADOW["recovery_observations"]
    recovery_levels = levels(SHADOW["recovery_tested_levels"])
    for height in range(1, SHADOW["last_height"] + 1):
        baseline = ()
        if any(lo <= height <= hi for lo, hi in SHADOW["baseline_spans"]):
            counts = {family: passes for family, passes, lo, hi, lo2, hi2, _, _ in paid
                      if lo <= height <= hi or lo2 <= height <= hi2}
            if 722 <= height <= 744:
                counts[7] = 16  # Real late records outside both closed windows.
            baseline = tuple(observed(i, passes=counts.get(i, 0)) for i in range(32))
            if height not in SHADOW["credit_only"]:
                useful[height] = capacity.Delivery(score=1)
        if recovery_start <= height <= recovery_end:
            baseline = tuple(observed(i, band, 0) for i, band in enumerate(recovery_levels))
        if any(lo <= height <= hi for lo, hi in SHADOW["full_score_heights"]):
            useful[height] = capacity.Delivery(score=SHADOW["score_raw"])
        rows.append(outcome.CheckedHeight(height, baseline))
    return tuple(rows), useful


def feed_shadow(registry, rows, delivery, prefix=()):
    controller, difficulty = prefix[-1] if prefix else (
        capacity.Controller(), outcome.Difficulty(outcome.Plan.initial(registry), 1))
    snapshots = list(prefix) if prefix else [(controller, difficulty)]
    for row in rows[controller.height:]:
        before = controller
        controller = controller.advance(PARENT, row.height, delivery.get(row.height, capacity.Delivery()))
        if len(controller.pending) < len(before.pending):
            end = row.height - 24
            history = rows[max(0, end - 288):end]
            difficulty = difficulty.update(registry, row.height, history, price(controller.capacity.score))
        snapshots.append((controller, difficulty))
    return snapshots


class ShadowClock(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = rule_fixture.enabled()
        cls.rows, cls.delivery = shadow_inputs()
        cls.history = feed_shadow(cls.registry, cls.rows, cls.delivery)

    def test_plan_carries_past_the_last_representable_update(self):
        last = 18446744073709551480
        registry = self.registry
        difficulty = outcome.Difficulty(outcome.Plan.initial(registry), last - 1)
        closed = difficulty.update(registry, last, (), price(5))
        self.assertEqual(closed.last_update, last)
        self.assertGreater(outcome.DELIVERY_RULES.next_close(last, 0), MAX_U64)
        self.assertEqual(closed.successor(registry, registry, rules_upgrade=True, height=last + 1), closed)
        controller = capacity.Controller(height=last).advance(PARENT, last + 1)
        start = trials.open_trial(controller.height + 1, 0)
        self.assertLessEqual(start.b + 100, MAX_U64)

    def test_complete_branch_window_and_frozen_start_terms(self):
        for close, first, second, end, exp, prior, scale, raised, rows, work, size in SHADOW["windows"]:
            with self.subTest(close=close):
                before, difficulty_before = self.history[close - 1]
                controller, difficulty = self.history[close]
                self.assertEqual(self.history[close + 1][1], difficulty)
                self.assertEqual(difficulty.last_update, close)
                self.assertEqual(difficulty_before.plan.scale, prior)
                self.assertEqual(difficulty.plan, outcome.Plan(scale, levels(raised)))
                self.assertEqual(tuple(controller.capacity), (exp, 0, 0, 0))
                self.assertEqual((before.pending[0].height, before.pending[-1].height), (second, close - 1))
                self.assertEqual(tuple(o.height for o in controller.pending), tuple(range(end + 1, close + 1)))
                eligible = self.rows[max(0, end - 288):end]
                self.assertEqual((eligible[0].height, eligible[-1].height), (first or second, end))
                self.assertEqual(len(eligible), 144 if first is None else 288)
                schedule = difficulty.plan.schedule(self.registry)
                self.assertEqual((schedule.rows, *price(exp).panel(schedule)), (rows, work, size))

        for a, anchor, j, c, s, f, b, scale, exp, raised in SHADOW["starts"]:
            with self.subTest(start=a):
                trial = trials.open_trial(a, 0)
                controller, difficulty = self.history[trial.anchor_height]
                frozen = outcome.FrozenPlan(self.registry, difficulty.plan)
                self.assertEqual((trial.anchor_height, trial.j, trial.c, trial.s, trial.f, trial.b),
                                 (anchor, j, c, s, f, b))
                self.assertEqual(frozen.plan, outcome.Plan(scale, levels(raised)))
                self.assertEqual(controller.capacity.score, exp)
                self.assertEqual(trials.landing_start(b, 0), a)
                self.assertEqual((trials.landing_start(b - 1, 0), trials.landing_start(b + 1, 0)),
                                 (a - 1, a + 1))
                live = self.history[b - 1][0].capacity
                self.assertEqual(live.for_landing(controller.capacity).score,
                                 min(exp, live.score))
        next_window = iter(SHADOW["windows"])
        boundary = next(next_window)
        exp, scale, raised = 0, 0, ()
        for start in range(1, SHADOW["last_height"] - 16):
            if start == boundary[0] + 1:
                exp, scale, raised = boundary[4], boundary[6], boundary[7]
                boundary = next(next_window, (SHADOW["last_height"],))
            trial = trials.open_trial(start, 0)
            anchor, state = self.history[trial.anchor_height]
            self.assertEqual((trial.b, anchor.capacity.score, state.plan), (
                start + 17, exp, outcome.Plan(scale, levels(raised)),
            ))
            row = self.rows[trial.b - 1]
            for record in row.regular_baseline:
                self.assertGreater(state.plan.scale, 0)
                self.assertEqual(record.level, state.plan.levels[record.id])
        self.assertEqual([row.height for row in self.rows[432:576] if row.regular_baseline],
                         list(range(474, 577)))

    def test_passes_and_distinct_height_thresholds_each_window(self):
        previous = self.history[743][1]
        rows = self.rows[432:720]
        for family, passes, _, _, _, _, first, second in SHADOW["matrix"]:
            with self.subTest(family=family):
                for band, count in zip((rows[:144], rows[144:]), (first, second), strict=True):
                    self.assertEqual(sum(sum(row.regular_baseline[family].first_jobs) == passes
                                         for row in band if row.regular_baseline), count)
        baseline = self.history[744][1].plan
        for window_index in (0, 1):
            for passes in VECTORS["thresholds"]["passes"]:
                for count in VECTORS["thresholds"]["heights"]:
                    with self.subTest(window=window_index, passes=passes, heights=count):
                        # Family 1's other window stays at exactly 12 passes and 96 heights.
                        edited = list(rows)
                        for offset in range(144):
                            i = window_index * 144 + offset
                            row = rows[i]
                            if row.regular_baseline:
                                records = list(row.regular_baseline)
                                records[1] = observed(1, passes=passes if offset >= 144 - count else 0)
                                edited[i] = replace(row, regular_baseline=tuple(records))
                        stepped = previous.update(self.registry, 744, tuple(edited), price(5))
                        should_raise = passes >= 12 and count >= 96
                        expected = list(baseline.levels)
                        expected[1] = int(should_raise)
                        self.assertEqual(stepped.plan, outcome.Plan(2, tuple(expected)))

        for height in (576, 720):
            with self.subTest(credit_only=height):
                self.assertNotIn(height, self.delivery)
                self.assertEqual(previous.update(self.registry, 744, rows, price(5)).plan.levels[8], 1)
                i = height - 433
                without = rows[:i] + (outcome.CheckedHeight(height),) + rows[i + 1:]
                self.assertEqual(previous.update(self.registry, 744, without, price(5)).plan.levels[8], 0)
                self.assertIn(height - 1, self.delivery)
        self.assertEqual(baseline.levels[7], 0)
        self.assertEqual(sum(self.rows[721].regular_baseline[7].first_jobs), 16)

    def test_missing_and_invalid_records_leave_clean_retry_identical(self):
        previous = self.history[743][1]
        good = self.rows[432:720]
        expected = self.history[744][1]
        first_regular = 41
        original = good[first_regular]
        record = original.regular_baseline[0]
        history_error = "missing checked outcome history"

        for height in (743, 744, 745):
            with self.subTest(height=height):
                if height == 744:
                    self.assertEqual(previous.update(self.registry, height, good, price(5)), expected)
                else:
                    with self.assertRaisesRegex(ValueError, "delivery update height"):
                        previous.update(self.registry, height, good, price(5))
        for bad in (good[:-1], good + (self.rows[720],), good[:1] + good[:1] + good[2:],
                    good[:143] + good[144:145] + good[143:144] + good[145:]):
            with self.subTest(heights=len(bad)):
                with self.assertRaisesRegex(consensus.Pending, history_error):
                    previous.update(self.registry, 744, bad, price(5))
                self.assertEqual(previous.update(self.registry, 744, good, price(5)), expected)

        original_ids = original.regular_baseline
        for records, error in (
            ((record,) * 2 + original_ids[2:], "outcome observation order"),
            (original_ids[1::-1] + original_ids[2:], "outcome observation order"),
            *(( (replace(record, first_jobs=jobs), *original_ids[1:]), "outcome observation")
              for jobs in (record.first_jobs[:-1], record.first_jobs + (True,), (1,) + record.first_jobs[1:])),
            *(( (replace(record, level=band), *original_ids[1:]), "outcome observation")
              for band in (-1, 8)),
            ((replace(original_ids[-1], id=32),), "outcome observation"),
        ):
            with self.subTest(error=error, first=records[0]):
                bad = good[:first_regular] + (replace(original, regular_baseline=records),) + good[first_regular + 1:]
                with patch.object(outcome.Price, "scale", side_effect=AssertionError("premature pricing")):
                    with self.assertRaisesRegex(ValueError, error):
                        previous.update(self.registry, 744, bad, price(5))
                self.assertEqual(previous.update(self.registry, 744, good, price(5)), expected)

    def test_replay_replacement_rebuilds_every_surviving_plan_and_start(self):
        case = VECTORS["replacement"]
        h = case["height"]
        start, end = SHADOW["recovery_observations"]
        bands = levels(case["recovery_tested_levels"])
        rows = (self.rows[:h - 1] + (outcome.CheckedHeight(h),) + self.rows[h:start - 1]
                + checked(start, end, tuple(observed(i, band, 0) for i, band in enumerate(bands)))
                + self.rows[end:])
        replayed = feed_shadow(self.registry, rows, self.delivery, self.history[:h])
        rebuilt = feed_shadow(self.registry, rows, self.delivery)
        self.assertEqual(replayed, rebuilt)
        self.assertEqual(replayed[:case["first_different_update"]], self.history[:case["first_different_update"]])
        self.assertEqual(replayed[case["last_shared_tip"]], self.history[575])
        self.assertNotEqual(replayed[744][1], self.history[744][1])
        self.assertEqual(trials.landing_start(case["first_different_landing"], 0),
                         case["first_different_start"])
        for height in range(744, SHADOW["last_height"] + 1):
            with self.subTest(height=height):
                live, state = replayed[height]
                original, original_state = self.history[height]
                self.assertEqual(live, original)
                self.assertEqual(state.plan.levels, levels(case["raised"]))
                self.assertEqual(state.plan.scale, 0 if 1032 <= height < 1176 else 2)
                self.assertNotEqual(state.plan, original_state.plan)
                stored = outcome.FrozenPlan(self.registry, state.plan)
                self.assertEqual(price(live.capacity.score).panel(stored.schedule),
                                 (BASE_PRICE, 145840) if 1032 <= height < 1176 else tuple(case["panel"]))
                start = trials.open_trial(height + 1, 0)
                self.assertEqual(start.anchor_height, height)
                self.assertEqual(stored.plan, rebuilt[start.anchor_height][1].plan)

        a = trials.open_trial(744, 0)
        b = trials.open_trial(745, 0)
        self.assertEqual(replayed[a.anchor_height][1].plan, self.history[a.anchor_height][1].plan)
        self.assertNotEqual(replayed[b.anchor_height][1].plan, self.history[b.anchor_height][1].plan)


class SwitchClock(TestCase):
    def test_policy_zero_then_10081_activation_keeps_origin_and_lag(self):
        switch = VECTORS["switch"]
        activation = switch["activation"]
        launch, active = outcome.Registry.launch(), rule_fixture.enabled()
        controller = capacity.Controller()
        state = outcome.Difficulty(outcome.Plan.initial(launch), 1)
        rows = []
        snapshots = {}
        window_ends = {close: (first, last, scale) for close, first, last, scale in switch["windows"]}
        for height in range(1, switch["starts"][-1][1] + 1):
            prior = controller
            warm = (height - 1) // 144 < switch["warm_windows"]
            full = (height - 1) % 144 < (8 if warm else 4) or height == activation + 4
            delivery = capacity.Delivery(score=switch["score_raw"] if full else 0)
            if height == activation:
                delivery = capacity.Delivery()
                state = state.successor(launch, active, rules_upgrade=True, height=height)
                self.assertEqual((state.plan, state.comparable_since), (outcome.Plan(0, ZERO), 10081))
                self.assertEqual((prior.pending[0].height, prior.pending[-1].height), (9937, 10080))
            # The first eligible checked regular height is the landing at 10122.
            probes = tuple(observed(i, passes=11) for i in range(32)) if height >= switch["first_observation"] else ()
            rows.append(outcome.CheckedHeight(height, probes))
            controller = controller.advance(PARENT, height, delivery)
            if height >= activation:
                self.assertEqual((controller.origin, tuple(controller.capacity)), (0, (switch["warm_windows"], 0, 0, 0)))
            if height in window_ends:
                first, last, scale = window_ends[height]
                self.assertEqual((prior.pending[0].height, controller.pending[0].height), (first, last + 1))
                recent = tuple(rows[last - 288:last])
                state = state.update(active, height, recent, price(10))
                self.assertEqual(state.plan, outcome.Plan(scale, ZERO))
                self.assertEqual((state.comparable_since, state.last_update), (10081, height))
            snapshots[height] = state

        for a, b, scale in switch["starts"]:
            with self.subTest(start=a):
                start = trials.open_trial(a, 0 if a < activation else activation)
                self.assertEqual(start.b, b)
                self.assertEqual(trials.landing_start(b, activation), a if scale is not None else None)
                if scale is not None:
                    self.assertEqual(snapshots[a - 1].plan, outcome.Plan(scale, ZERO))
        self.assertIsNone(trials.landing_start(10081, 0, transition=True))
        for landing in range(activation, activation + 18):
            self.assertIsNone(trials.landing_start(landing, activation))
        for a in range(activation + 1, switch["starts"][-1][1] - 16):
            start = trials.open_trial(a, activation)
            scale = next((scale for close, _, _, scale in reversed(switch["windows"]) if close < a), 0)
            self.assertEqual((start.j, start.b), ((a - 1 - activation) // 18, a + 17))
            self.assertEqual(snapshots[a - 1].plan.scale, scale)
        self.assertEqual(list(trials.registering_starts(10081, 0, transition=True)), [])
        self.assertEqual(list(trials.registering_starts(10082, 10081)), [10082])
        self.assertEqual(list(trials.registering_starts(10083, 10081)), [10082, 10083])

        first, second = snapshots[10104], snapshots[10248]
        recent = tuple(rows[10080:10368])
        for height in (10104, 10392):
            with self.assertRaisesRegex(ValueError, "delivery window out of sequence"):
                first.update(active, height, recent, price(10))
        with self.assertRaisesRegex(consensus.Pending, "missing checked outcome history"):
            second.update(active, 10392, recent[:-1], price(10))
        self.assertEqual(second.update(active, 10392, recent, price(10)), snapshots[10392])
        changed = rule_fixture.enabled([0])
        for height in (10105, 10247, 10248):
            installed = first.successor(active, changed, rules_upgrade=True, height=height)
            self.assertEqual(installed.plan, outcome.Plan(0, ZERO))
            if height == 10248:
                with self.assertRaisesRegex(ValueError, "delivery window out of sequence"):
                    installed.update(changed, 10248, (), price(10))
                self.assertEqual(installed.update(changed, 10392, (), price(10)).plan.scale, 1)
            else:
                self.assertEqual(installed.update(changed, 10248, (), price(10)).plan.scale, 1)
        with self.assertRaisesRegex(ValueError, "delivery window out of sequence"):
            first.successor(active, changed, rules_upgrade=True, height=10249)

    def test_boundary_switches_membership_and_installed_migration_layout(self):
        launch, active = outcome.Registry.launch(), rule_fixture.enabled()
        initial = outcome.Difficulty(outcome.Plan(2, ZERO), 1, 600)
        history = checked(433, 720, (observed(0),))
        changed = rule_fixture.enabled([1])
        controller = capacity.Controller(capacity=capacity.Capacity(score=4))
        for height in range(1, 744):
            # Two full windows of established exponents are enough to keep the seeded budget steady.
            raw = 11520000000000000 if (height - 1) % 144 < (8 if height >= 577 else 4) else 0
            controller = controller.advance(PARENT, height, capacity.Delivery(score=raw))
        self.assertEqual(controller.capacity.score, 4)
        boundary = controller.advance(PARENT, 744)
        self.assertEqual((boundary.capacity.score, boundary.pending[0].height, boundary.origin), (5, 721, 0))

        for event, after in VECTORS["boundary_switches"]:
            for height, scale in zip((743, 744, 745), after, strict=True):
                with self.subTest(event=event, height=height):
                    before = initial if event != "enablement" else outcome.Difficulty(outcome.Plan(0, ZERO), 1)
                    registry = launch if event == "enablement" else active
                    reset = event in ("enablement", "changed registry")
                    successor = changed if event == "changed registry" else active
                    if height <= 744:
                        before = before.successor(registry, successor, rules_upgrade=reset, height=height)
                        registry = successor
                    if height == 744 and reset:
                        with self.assertRaisesRegex(ValueError, "delivery window out of sequence"):
                            before.update(registry, 744, (), price(5))
                        at_close = before
                    elif registry.enabled:
                        install_large = event == "successful migration to larger layout" and height <= 744
                        terms = price(5, rule_fixture.large_layout()) if install_large else price(5)
                        at_close = before.update(registry, 744, history, terms)
                        self.assertEqual(at_close.last_update, 744)
                    else:
                        at_close = before
                    if height == 745:
                        at_close = at_close.successor(registry, successor, rules_upgrade=reset, height=height)
                    self.assertEqual(at_close.plan.scale, scale)
                    self.assertEqual(at_close.comparable_since, height if reset else 1)
                    expected_levels = levels([0]) if event in (
                        "membership only", "migration loss", "rejection", "failed preflight"
                    ) or height == 745 and event in (
                        "changed registry", "successful migration to larger layout"
                    ) else ZERO
                    self.assertEqual(at_close.plan.levels, expected_levels)
                    self.assertEqual(trials.landing_start(height + 16, height), None)
                    self.assertEqual(trials.landing_start(height + 17, height), None)
                    self.assertEqual(trials.landing_start(height + 18, height), height + 1)

    def test_measurement_boundary_and_wrong_levels_through_lag(self):
        registry = rule_fixture.enabled()
        previous = outcome.Difficulty(outcome.Plan(2, ZERO), 1, 600)
        history = checked(433, 720, (observed(0),))
        for since, expected in ((432, 1), (433, 1), (434, 0)):
            with self.subTest(comparable_since=since):
                changed = replace(previous, comparable_since=since)
                self.assertEqual(changed.update(registry, 744, history, price(5)).plan.levels[0], expected)
        for since in (720, 721, 722):
            with self.subTest(change_in_lag=since):
                changed = replace(previous, comparable_since=since)
                first = changed.update(registry, 744, history, price(5))
                second = first.update(registry, 888, checked(577, 864, (observed(0),)), price(5))
                third = second.update(registry, 1032, checked(721, 1008, (observed(0),)), price(5))
                self.assertEqual((first.plan.levels[0], second.plan.levels[0], third.plan.levels[0]),
                                 (0, 0, int(since != 722)))
        raised = previous.update(registry, 744, history, price(5))
        for tested, expected in VECTORS["thresholds"]["tested_levels"]:
            rows = checked(577, 864, (observed(0, tested),))
            stepped = raised.update(registry, 888, rows, price(10))
            self.assertEqual(stepped.plan.levels[0], expected)
        for end_of_old_starts in (760, 761, 762):
            with self.subTest(landing=end_of_old_starts):
                self.assertEqual(trials.landing_start(end_of_old_starts, 0), end_of_old_starts - 17)
                anchor = end_of_old_starts - 18
                frozen = raised if anchor >= 744 else previous
                self.assertEqual(frozen.plan.levels[0], int(end_of_old_starts >= 762))

    def test_registry_change_in_lag_carries_levels_by_id_and_appends(self):
        registry = rule_fixture.enabled((0, 1, 3))
        previous = outcome.Difficulty(outcome.Plan(2, (7, 1, 6) + (0,) * 29), 1, 600)
        entries = list(registry.families)
        entries[0] = replace(entries[0], enabled=False)
        entries[1] = replace(entries[1], generator=2)
        entries.append(outcome.Family(32, enabled=True))
        successor = outcome.Registry(tuple(entries))
        self.assertEqual(tuple(f.id for f in successor.enabled), (1, 3, 32))
        self.assertEqual((successor.weight(0), successor.weight(32).denominator), (0, 48))
        for height, due in ((720, 744), (721, 744), (743, 744), (744, 888)):
            with self.subTest(switch=height):
                changed = previous.successor(registry, successor, rules_upgrade=True, height=height)
                self.assertEqual(changed.plan, outcome.Plan(0, (7, 1, 6) + (0,) * 30))
                self.assertEqual((changed.comparable_since, changed.last_update), (height, 600))
                stepped = changed.update(successor, due, (), price(5))
                self.assertEqual(stepped.plan, outcome.Plan(2, changed.plan.levels))
                self.assertEqual(tuple(b.family.id for b in stepped.plan.schedule(successor).bands), (1, 1, 3, 32))


class PlanLimits(TestCase):
    def test_rotating_order_continues_after_long_family_exceeds_reserve(self):
        registry = rule_fixture.enabled((0, 1, 3))
        previous = outcome.Difficulty(outcome.Plan(1, ZERO), 1, 600)
        work = Work(Model(PRODUCTION))
        zero_price = price(5)
        short_0 = outcome.Plan(2, levels([0])).schedule(registry)
        both_short = outcome.Plan(2, levels([0, 1])).schedule(registry)
        long_only = outcome.Plan(2, levels([3])).schedule(registry)
        self.assertEqual(zero_price.panel(short_0), (743008425540608, 367088))
        self.assertEqual(zero_price.panel(both_short), (773396854864896, 383472))
        self.assertEqual(zero_price.panel(long_only), (948083466435584, 416240))
        for service, at_744, at_1032 in VECTORS["rotation"]:
            for close, first, last, raised in ((744, 433, 720, at_744), (1032, 721, 1008, at_1032)):
                with self.subTest(service=service, close=close):
                    # Enabled order [0,1,3]. Start index 2 at t=720 and 1 at t=1008.
                    state = previous if close == 744 else replace(previous, last_update=888)
                    allowance = outcome.Price(work, BASE_PRICE, service, exponent=5, score_unit=93386710045437)
                    rows = checked(first, last, tuple(observed(i) for i in (0, 1, 3)))
                    want = outcome.Plan(2, levels([] if raised is None else [raised]))
                    self.assertEqual(state.update(registry, close, rows, allowance).plan, want)

    def test_saturation_zero_recovery_and_disabled_band(self):
        registry = rule_fixture.enabled((0, 3))
        for level, expected in ((5, 6), (6, 7), (7, 7)):
            with self.subTest(level=level):
                previous = outcome.Difficulty(outcome.Plan(2, (level,) + ZERO[1:]), 1, 600)
                saturated = previous.update(registry, 744, checked(433, 720, (observed(0, level),)), price(34))
                self.assertEqual(saturated.plan, outcome.Plan(4, (expected,) + ZERO[1:]))
                cut = saturated.update(registry, 888, checked(577, 864, (observed(0, expected),)), price(0))
                self.assertEqual(cut.plan, outcome.Plan(0, saturated.plan.levels))
                self.assertEqual(cut.plan.schedule(registry).bands, ())
                recovered = cut.update(registry, 1032, checked(721, 1008), price(34))
                self.assertEqual(recovered.plan, outcome.Plan(2, saturated.plan.levels))
                off = rule_fixture.enabled((3,))
                held = cut.successor(registry, off, rules_upgrade=True, height=888)
                resumed = held.update(off, 1032, (), price(34))
                self.assertEqual(resumed.plan, outcome.Plan(1, saturated.plan.levels))
                self.assertEqual(tuple(b.family.id for b in resumed.plan.schedule(off).bands), (3,))

    def test_byte_and_slot_reserve_neighbors(self):
        registry = rule_fixture.enabled(family for family in range(32) if family != 3)
        extra = tuple(outcome.Family(i, enabled=True) for i in range(32, 57))
        registry = outcome.Registry(registry.families + extra)
        state = outcome.Difficulty(outcome.Plan.initial(registry), 1)
        work = Work(Model(PRODUCTION))
        for reveal_bytes, size, expected in ((12239, 1048575, 1), (12240, 1048576, 1), (12241, 1048577, 0)):
            with self.subTest(size=size):
                terms = outcome.Price(work, BASE_PRICE, SERVICE, reveal_bytes=reveal_bytes,
                                      exponent=1, score_unit=100000000000000000)
                schedule = outcome.Plan(1, (0,) * 57).schedule(registry)
                self.assertEqual(schedule.rows, 2440)
                self.assertEqual(terms.panel(schedule), (1792934375586816, size))
                self.assertEqual(state.update(registry, 168, (), terms).plan.scale, expected)
        for exponent, expected in ((0, 0), (1, 1), (2, 1)):
            with self.subTest(exponent=exponent):
                terms = outcome.Price(work, BASE_PRICE, SERVICE, reveal_bytes=12240,
                                      exponent=exponent, score_unit=100000000000000000)
                self.assertEqual(state.update(registry, 168, (), terms).plan.scale, expected)

    def test_plan_levels_scale_holes_and_prospective_scale_ceiling(self):
        registry = rule_fixture.enabled((0,))
        off = rule_fixture.enabled((3,))
        for level, accepted in ((-1, False), (0, True), (1, True), (6, True), (7, True), (8, False)):
            with self.subTest(level=level):
                plan = outcome.Plan(2, (level,) + ZERO[1:])
                if accepted:
                    self.assertEqual(outcome.Plan.decode(plan.encode(registry), registry), plan)
                else:
                    with self.assertRaisesRegex(ValueError, "outcome plan levels"):
                        plan.schedule(registry)
        for scale, accepted in ((-1, False), (0, True), (1, True), (2, True), (3, False), (4, True),
                                (4095, False), (4096, True), (4097, False), (8191, False),
                                (8192, True), (8193, False), (16384, False), (2**32, False)):
            with self.subTest(scale=scale):
                plan = outcome.Plan(scale, ZERO)
                if accepted:
                    self.assertEqual(outcome.Plan.decode(plan.encode(registry), registry), plan)
                else:
                    with self.assertRaisesRegex(ValueError, "outcome scale"):
                        plan.schedule(registry)
        for scale in (0, 1, 2):
            plan = outcome.Plan(scale, levels([0]))
            if scale == 1:
                with self.assertRaisesRegex(ValueError, "outcome scale 1"):
                    plan.schedule(registry)
            else:
                plan.schedule(registry)
            self.assertEqual(plan.schedule(off).rows, (1544, 1608, 1672)[scale])
        for prior, expected in ((2048, 4096), (4096, 8192), (8192, 8192)):
            previous = outcome.Difficulty(outcome.Plan(prior, ZERO), 1, 600)
            self.assertEqual(previous.update(registry, 744, checked(433, 720), price(63)).plan.scale, expected)

    def test_live_cut_can_leave_zero_slots_on_unchanged_frozen_start(self):
        registry = rule_fixture.enabled()
        frozen = outcome.FrozenPlan(registry, outcome.Plan(4, (2,) * 32))
        for exponent, slots in ((0, 0), (1, 0), (2, 0), (3, 1), (4, 1), (6, 2), (7, 6)):
            with self.subTest(exponent=exponent):
                terms = price(exponent)
                panel = terms.panel(frozen.schedule)
                self.assertEqual(panel, (11919893527919616, 5976560))
                self.assertEqual(terms.slots(panel), slots)
        trial = trials.open_trial(745, 0)
        self.assertEqual((trial.anchor_height, trial.b, frozen.plan), (744, 762, outcome.Plan(4, (2,) * 32)))

    def test_work_reserve_u128_edge_and_input_widths(self):
        registry = rule_fixture.enabled((0,))
        schedule = outcome.Plan(1, ZERO).schedule(registry)
        work = Work(Model(PRODUCTION))
        previous = outcome.Difficulty(outcome.Plan.initial(registry), 1)
        work_u64_max = 18446744073709551615
        max_reserve = 340282366920938463463374607431768211455
        for service, expected in (
            (340282366920938463463374124110367755262, 1),
            (340282366920938463463374124110367755263, 1),
            (340282366920938463463374124110367755264, 0),
        ):
            with self.subTest(service=service):
                terms = outcome.Price(work, BASE_PRICE, service, exponent=1, score_unit=max_reserve)
                self.assertEqual(terms.panel(schedule), (161106775571456, 162912))
                self.assertEqual(previous.update(registry, 168, (), terms).plan.scale, expected)
        for unit in (0, 1, 2, max_reserve - 1, max_reserve, max_reserve + 1):
            if 0 < unit <= max_reserve:
                outcome.Price(work, BASE_PRICE, SERVICE, score_unit=unit)
            else:
                with self.assertRaisesRegex(ValueError, "outcome score budget"):
                    outcome.Price(work, BASE_PRICE, SERVICE, score_unit=unit)
        for exponent in (-1, 0, 1, work_u64_max - 1, work_u64_max, work_u64_max + 1):
            if 0 <= exponent <= work_u64_max:
                terms = outcome.Price(work, BASE_PRICE, SERVICE, exponent=exponent)
                if exponent >= work_u64_max - 1:
                    self.assertEqual(terms.slots(terms.panel(schedule)), work_u64_max)
            else:
                with self.assertRaisesRegex(ValueError, "outcome score budget"):
                    outcome.Price(work, BASE_PRICE, SERVICE, exponent=exponent)

    def test_static_comparison_stream_exceeding_u64(self):
        # Two fitting roster sizes and the first oversized one, using arithmetic only.
        terms = price(100)
        for families, desired, rows, size, stream in VECTORS["stream_rosters"]:
            with self.subTest(families=families, rows=rows):
                counts = ((0,) * 8, (families,) + (0,) * 6 + (families,))
                self.assertEqual(8193 * size, stream)
                self.assertEqual(terms.scale(counts, 8192), desired)

    def test_static_comparison_stream_u64_byte_neighbors(self):
        work = Work(Model(PRODUCTION))
        registry = rule_fixture.enabled((0,))
        counts = ((2,) + (0,) * 7, (0,) * 8)
        # Use two slots for the even neighbors and three for the odd limit.
        # Synthetic Reveal sizes make all three byte totals exact without allocating a stream.
        for stream, scale, chosen in ((MAX_U64 - 1, 1, 1), (MAX_U64, 2, 2), (MAX_U64 + 1, 1, 0)):
            with self.subTest(stream=stream):
                schedule = outcome.Plan(scale, ZERO).schedule(registry)
                reveal_bytes = stream // (scale + 1) - 80248 - 56 - (43 + 1024) * 16 * scale
                terms = outcome.Price(work, BASE_PRICE, SERVICE, reveal_bytes=reveal_bytes, exponent=64)
                _, size = terms.panel(schedule)
                self.assertEqual((scale + 1) * size, stream)
                self.assertEqual(terms.scale(counts, scale // 2), chosen)


class DeliveryClock(TestCase):
    def test_spec_retrieval_positions_numerators_and_delivery_windows(self):
        for name, scale, level, exponent, added, positions, score, points, total, after in (
            VECTORS["useful"]["examples"]
        ):
            with self.subTest(case=name):
                registry = rule_fixture.enabled(range(32) if name != "retrieval disabled" else
                                                tuple(i for i in range(32) if i != 3))
                schedule = outcome.Plan(scale, (level,) * 32).schedule(registry)
                self.assertEqual(schedule.retrieval_positions(), added)
                self.assertEqual(404352 + schedule.retrieval_positions(), positions)
                self.assertEqual(7 * PARENT.coefficients * positions, score)
                if name == "retrieval disabled":
                    self.assertEqual(registry.weight(0).denominator, 496)
                    self.assertEqual((schedule.rows, *price(5).panel(schedule)), (2536, 2912993241005056, 1712208))
                    self.assertEqual(price(5).slots(price(5).panel(schedule)), 6)
                elif name == "retrieval":
                    self.assertEqual((schedule.rows, *price(7).panel(schedule)), (3784, 11919893527919616, 5976560))
                controller = capacity.Controller(capacity=capacity.Capacity(score=exponent))
                delivery = capacity.Delivery(score=score, draw_positions=positions)
                self.assertEqual(delivery.points(PARENT, controller.capacity), (points, 0, 0, 0))
                for height in range(1, 169):
                    old = controller
                    controller = controller.advance(PARENT, height, delivery if height <= 144 else capacity.Delivery())
                self.assertEqual(sum(row.points[0] for row in old.pending), total)
                self.assertEqual(tuple(controller.capacity), (after, 0, 0, 0))
                self.assertEqual(tuple(row.height for row in controller.pending), tuple(range(145, 169)))

    def test_useful_counts_endpoint_indices_and_positive_quality_only(self):
        base = delivery_fixture.with_words(Model(TINY), EMBED, (((0, 0), 0x3f800000),))
        base = delivery_fixture.with_words(base, NORM, (((0,), 0x3f800000),))
        base = delivery_fixture.with_words(base, HEAD, (((1, 0), 0x3f800000),))
        other = delivery_fixture.with_words(base, HEAD, (((2, 0), 0x3f800000),))
        last = delivery_fixture.with_words(other, HEAD, (((3, 0), 0x3f800000),))
        endpoints = (base, other, other, last)
        self.assertEqual(tuple(map(capacity.scoring_coefficients, endpoints)), (2, 3, 3, 4))
        for quality, expected in ((-9223372036854775808, 8), (-1, 8), (0, 8), (1, 12), (9223372036854775807, 12)):
            comparisons = tuple(capacity.ComparisonDelivery(q, bytes([i]), ()) for i, q in enumerate((1, 1, quality)))
            with self.subTest(quality=quality):
                observed = capacity.useful_delivery(base, endpoints, comparisons, 5647232)
                self.assertEqual(observed, capacity.Delivery(score=expected * 5647232, draw_positions=5647232))
                self.assertEqual(capacity.useful_delivery(base, endpoints, comparisons, 5647232, regular=False),
                                 capacity.Delivery())
                self.assertEqual(capacity.useful_delivery(base, endpoints, comparisons, 5647232, timely=False),
                                 capacity.Delivery())
        for positions, score in ((0, 0), (1, 5), (404351, 2021755), (404352, 2021760), (404353, 2021765)):
            self.assertEqual(capacity.useful_delivery(base, endpoints[:2], comparisons[:1], positions),
                             capacity.Delivery(score=score, draw_positions=positions))
        with self.assertRaisesRegex(ValueError, "delivery endpoints"):
            capacity.useful_delivery(base, endpoints[:2], comparisons[:1], -1)
        with self.assertRaisesRegex(ValueError, "delivery endpoints"):
            capacity.useful_delivery(base, endpoints, comparisons[:1], 0)
        self.assertEqual(capacity.useful_delivery(base, endpoints[:2], (replace(comparisons[0], quality=0),), 5647232),
                         capacity.Delivery())

    def test_each_meter_applies_distinct_exact_cut_hold_and_raise_points(self):
        complete = capacity.Delivery(score=1440000000000000, data=8589934592,
                                     positions=65536, registrations=8)
        row = capacity.Delivery(score=1439999999664723, data=8589934590, positions=65535, destinations=131071)
        extra = capacity.Delivery(score=335276, data=2, positions=1, destinations=1)
        initial = capacity.Capacity(1, 1, 1, 1)
        self.assertEqual(row.points(PARENT, initial), (4294967294, 4294967295, 4294901760, 4294934528))
        self.assertEqual(extra.points(PARENT, initial), (0, 1, 65536, 32768))
        row = replace(row, score=1439999999664724)
        extra = replace(extra, score=335277)
        self.assertEqual(row.points(PARENT, initial), (4294967295, 4294967295, 4294901760, 4294934528))
        self.assertEqual(extra.points(PARENT, initial), (1, 1, 65536, 32768))
        for threshold, after_by_neighbor in ((4, (0, 1, 1)), (8, (1, 2, 2))):
            for delta, expected in zip((-1, 0, 1), after_by_neighbor, strict=True):
                controller = capacity.Controller(capacity=initial)
                for height in range(1, 169):
                    if height < threshold or height == threshold and delta >= 0:
                        delivery = complete
                    elif height == threshold and delta < 0:
                        delivery = row
                    elif height == threshold + 1 and delta > 0:
                        delivery = extra
                    else:
                        delivery = capacity.Delivery()
                    controller = controller.advance(PARENT, height, delivery)
                self.assertEqual(tuple(controller.capacity), (expected,) * 4)

        # A draw frozen at the old price stays subject to the live cut.
        for anchor, live, effective in (((5, 0, 2, 5), (4, 1, 2, 4), (4, 0, 2, 4)),
                                        ((3, 0, 2, 3), (4, 1, 1, 4), (3, 0, 1, 3))):
            self.assertEqual(tuple(capacity.Capacity(*live).for_landing(capacity.Capacity(*anchor))), effective)

    def test_clock_width_and_trial_deadline_neighbors(self):
        controller = capacity.Controller(height=168)
        for height in (168, 169, 170):
            if height == 169:
                self.assertEqual(controller.advance(PARENT, height).height, height)
            else:
                with self.assertRaisesRegex(ValueError, "capacity height"):
                    controller.advance(PARENT, height)
        limit = 18446744073709551615
        last_start = 18446744073709551498
        for start, succeeds in ((0, False), (1, True), (2, True), (last_start - 1, True), (last_start, True),
                                (last_start + 1, False)):
            with self.subTest(start=start):
                if succeeds:
                    trial = trials.open_trial(start, 0)
                    self.assertLessEqual(trial.b + 100, limit)
                else:
                    with self.assertRaisesRegex(ValueError, "trial start" if not start else "trial deadline"):
                        trials.open_trial(start, 0)
        for height, succeeds in ((limit - 1, True), (limit, True), (limit + 1, False)):
            controller = capacity.Controller(height=height - 1)
            if succeeds:
                self.assertEqual(controller.advance(PARENT, height).height, height)
            else:
                with self.assertRaisesRegex(ValueError, "capacity height"):
                    controller.advance(PARENT, height)


class CheckedJobs(TestCase):
    def test_tested_band_first_sixteen_and_late_work_reservation(self):
        from concurrent.futures import ThreadPoolExecutor
        from tempfile import TemporaryDirectory
        from threading import Event

        from reference.py.nacre_ref.families import history
        from reference.py.nacre_ref.families.test_integration import _answer
        from reference.py.nacre_ref.scorer import SCORER
        from reference.py.nacre_ref.node_jobs import JobExecution, JobReservation, job_memory
        from reference.py.nacre_ref.node_stream import Reservations, Resources

        source = job_fixture.JobExecutionTests()
        source.setUpClass()
        draw = source.draw((10,), scale=4, level=1)
        self.assertEqual([(b.family.id, b.level, b.first, b.quota) for b in draw.schedule.bands],
                         [(10, 0, 1544, 32), (10, 1, 1576, 32)])
        # Use the configured or staged tokenizer. Skip if neither is available.
        raw = job_fixture.tokenizer()
        available = Resources(memory=2**31)
        failure = (154820,)
        passed = 4294967296

        with TemporaryDirectory() as directory:
            planner = Reservations(lambda: available, directory)
            with JobExecution.for_test(job_fixture.SETTINGS, resources=planner, tokenizer=raw) as jobs:
                position = 1576
                request = jobs.generated_job(draw, position)
                winner = _answer(request)
                resident = planner._used[0]
                required = job_memory(JobReservation("history", draw=draw, position=position, job=request))
                entered, release = Event(), Event()

                def pin():
                    with planner.hold(memory=4096):
                        entered.set()
                        release.wait(10)

                with ThreadPoolExecutor(max_workers=1) as pool:
                    reader = pool.submit(pin)
                    try:
                        self.assertTrue(entered.wait(10))
                        for available in (None, Resources(memory=resident + 4096 + required - 1)):
                            with patch.object(history, "replay", wraps=history.replay) as check:
                                with self.assertRaisesRegex(consensus.Pending, "local memory capacity"):
                                    jobs.check_endpoint(draw, position, (passed, []), winner)
                                check.assert_not_called()
                            self.assertEqual(planner._used[0], resident + 4096)
                        for free in (required, required + 1):
                            available = Resources(memory=resident + 4096 + free)
                            jobs.check_endpoint(draw, position, (passed, []), winner)
                            self.assertEqual(planner._used[0], resident + 4096)
                    finally:
                        release.set()
                        reader.result(timeout=10)
                available = Resources(memory=2**31)
                self.assertEqual(planner._used[0], resident)
                causal_draw = source.draw((10,))
                causal = (0, *_answer(jobs.generated_job(causal_draw, 1544)))
                with jobs.scorer(job_fixture.transitions(causal), SCORER) as scorer:
                    self.assertEqual(jobs.score_endpoint(causal_draw, 1544, scorer), ((passed, []), causal))

                # 16 low-band passes and a later upper-band pass must add no eligible baseline passes.
                registry = rule_fixture.enabled((10,))
                plan = outcome.OutcomeDraw.decode(draw.wire, registry).plan
                for first_passes in (11, 12, 13):
                    inputs = ((1544, 1559), (1576, 1592))
                    results = {}
                    for start, end in inputs:
                        for index in range(start, end + 1):
                            success = start == 1544 or index - start < first_passes or index == 1592
                            trace = _answer(jobs.generated_job(draw, index)) if success else failure
                            jobs.check_endpoint(draw, index, (passed if success else 0, []), trace)
                            results[index] = success
                    baseline = outcome.Observation(10, 1, tuple(results[i] for i in range(1576, 1592)))
                    self.assertEqual(sum(baseline.first_jobs), first_passes)
                    self.assertEqual((sum(results[i] for i in range(1544, 1560)), results[1592]), (16, True))
                    previous = outcome.Difficulty(plan, 1, 600)
                    rows = checked(433, 720, (baseline,))
                    stepped = previous.update(registry, 744, rows, price(10))
                    self.assertEqual(stepped.plan.levels[10], 1 if first_passes == 11 else 2)
                self.assertEqual(planner._used[0], resident)
            self.assertEqual(planner._used, [0, 0, 0])


class Finality(TestCase):
    @classmethod
    def setUpClass(cls):
        class Fixture(branch_fixture.PaidScoreHistory):
            pass

        cls.addClassCleanup(Fixture.doClassCleanups)
        Fixture.setUpClass()
        cls.fixture = Fixture

    def test_admitted_fault_before_pin_and_late_fault_stop(self):
        fixture = self.fixture
        matrix = VECTORS["finality"]
        suffix = []
        with patch.object(branch_fixture.v.secrets, "randbelow", return_value=1):
            target = replay.replay(fixture.net, fixture.p, fixture.bad_body.encode(), fixture.payloads,
                                   header=fixture.bad.encode())
        self.assertEqual((target.child.height, target.checked), (matrix["origin"], 49))
        proof = target.table.dispute(fixture.bad.id, 0)
        against = (fixture.bad.id, 0)
        suffix.append(target)
        for _ in range(25):
            suffix.append(replay.replay(fixture.net, suffix[-1].child, consensus.Body().encode(),
                                        producer=fixture.producer))
        for descendants, tip, pinned in matrix["cases"]:
            with self.subTest(descendants=descendants):
                index = replay.BranchIndex(fixture.p)
                for result in suffix[:descendants + 1]:
                    index.add(result)
                if descendants in matrix["before_pin"]:
                    self.assertTrue(index.dispute(proof)["upheld"])
                    self.assertIs(index.select(), fixture.p)
                    self.assertEqual(index.pin, (126, fixture.p.id))
                    self.assertEqual(index.excluded, {result.child.id for result in suffix[:descendants + 1]})
                    self.assertEqual(index.tip.state, fixture.p.state)
                    self.assertEqual(index.tip.controller, fixture.p.controller)
                    self.assertEqual(index.tip.book.committed_root(), fixture.p.book.committed_root())
                    self.assertEqual(index.tip.registrations, fixture.p.registrations)
                    self.assertEqual(index.tip.supply, fixture.p.supply)
                    index.add(fixture.good)
                    self.assertIs(index.select(), fixture.good.child)
                if descendants in matrix["after_pin"]:
                    index = replay.BranchIndex(fixture.p)
                    for result in suffix[:descendants + 1]:
                        index.add(result)
                    selected = index.select()
                    self.assertEqual((selected.height, index.pin), (tip, (pinned, selected.ids[pinned])))
                    with self.assertRaisesRegex(ValueError, "finality-conflict"):
                        index.dispute(proof)
                    self.assertTrue(index.stopped)
                    with self.assertRaisesRegex(ValueError, "finality-conflict"):
                        index.select()
                    self.assertIs(index.tip, selected)
                    restored = replay.BranchIndex.resume(index.nodes[index.pin[1]], index.private_state())
                    self.assertTrue(restored.stopped)
                    self.assertEqual(restored.evidence[against], proof)
                self.assertEqual(index.evidence[against], proof)


class BlockReplayHandoff(TestCase):
    @classmethod
    def setUpClass(cls):
        from reference.py.nacre_ref import upgrade
        from reference.py.nacre_ref.nbe import H, u64, u128, V1
        from reference.py.nacre_ref.network import state
        from reference.py.tests.checkpoints import fake_work
        from reference.py.tests import test_node_selection as selection

        selection.CheckedSelection.setUpClass()
        fixture = selection.CheckedSelection()
        cls.network, cls.parent = fixture.net, fixture.boundary
        selected = replay.checked_activation(cls.network, cls.parent, {})
        cls.column = selected.column(cls.parent)
        cls.data = consensus.V7 + b"\x00\x00\x01" + H("transition", selected.transition.encode()) + b"\x00\x00"
        h = cls.parent.height + 1
        book, _, burned, _ = replay.start_block(cls.parent, selected)
        book.values[23, u64(h)] = V1 + u64(0) + cls.parent.model.id
        book.award(h + 100, fixture.producer, 100000)
        cls.supply = cls.parent.supply - burned + 100000
        cls.expected_state = state(None, H("upgrade-state", upgrade.proposal_state(book, cls.column.rules)),
                                   cls.parent.minimum, book, cls.supply)
        cls.credit = u64(h + 100) + fixture.producer, V1 + u128(100000)
        header = fixture.header(cls.parent, cls.column, cls.data)
        cls.template = consensus.TestHeader(**vars(replace(header, state=H("state", cls.expected_state))))
        cls.enterClassContext(fake_work())
        cls.header = cls.template.mine(ids=cls.parent.ids).encode()

    def test_policy_zero_reader_rejects_isolated_switch_pins(self):
        self.assertEqual((self.parent.height, self.parent.column.policy, self.column.policy), (8064, 0, 1))
        index = replay.BranchIndex(self.parent)
        root = self.parent.book.committed_root()
        with patch.object(self.network, "_test_profile", None):
            with self.assertRaises(replay.UnsupportedSuccessor):
                index.stage(self.network, self.parent, self.data, header=self.header)
        self.assertIs(index.tip, self.parent)
        self.assertEqual((self.parent.book.committed_root(), index.results), (root, {}))

    def test_isolated_switch_installs_the_initial_plan_only_after_settlement(self):
        index = replay.BranchIndex(self.parent)
        root = self.parent.book.committed_root()
        wrong = replace(self.template, state=bytes(32)).mine(ids=self.parent.ids)
        with self.assertRaisesRegex(ValueError, "header commitments"):
            index.stage(self.network, self.parent, self.data, header=wrong.encode())
        self.assertEqual((index.tip, index.results, index.known), (self.parent, {}, set()))
        self.assertIsNone(self.parent.outcome_difficulty)
        child = index.stage(self.network, self.parent, self.data, header=self.header).child
        self.assertEqual((child.state, child.supply, child.improvements, child.target),
                         (self.expected_state, self.supply, self.parent.improvements, self.parent.target))
        key, value = self.credit
        self.assertEqual(child.book.values[17, key], value)
        self.assertEqual(child.outcome_difficulty.plan, outcome.Plan(0, ZERO))
        self.assertEqual(child.outcome_difficulty.comparable_since, child.height)
        self.assertEqual(self.parent.book.committed_root(), root)
        self.assertIsNone(self.parent.outcome_difficulty)
        self.assertIs(index.select(), child)
