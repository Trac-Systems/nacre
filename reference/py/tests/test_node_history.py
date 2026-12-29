"""Checked probes, delivered capacity and Plan history through Python replay."""
from dataclasses import replace
from itertools import chain
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import admission, capacity, consensus, node_stats, outcome, replay
from reference.py.nacre_ref.model import PRODUCTION, Model
from reference.py.nacre_ref.nbe import H, u64
from reference.py.nacre_ref.scorer import F
from reference.py.nacre_ref.verification import Comparison
from reference.py.tests import test_node_isolated_profile as p1, test_node_settlement as p13, test_node_proof as p14
from reference.py.tests import test_node_arithmetic_vectors as v2, test_node_clock_vectors as v4
from reference.py.tests.test_upgrades import checkpoint_at


class CheckedProbes(TestCase):
    @classmethod
    def setUpClass(cls):
        v2.ArithmeticVectors.setUpClass()

    def test_only_first_regular_comparison_and_tested_band(self):
        draw = v2.ArithmeticVectors.draw((0, 3), 4, ((0, 1), (3, 1)), bytes(32))
        self.assertEqual([(b.family.id, b.level, b.quota) for b in draw.schedule.bands],
                         [(0, 0, 32), (0, 1, 32), (3, 0, 128), (3, 1, 128)])
        model = Model()
        pair = Comparison(1, draw, model, model)
        for passes in (11, 12, 13):
            recipe = dict(stored=(), outcomes=((0, 0, 0, 0, 32), (0, 1, 0, 0, passes),
                                               (3, 0, 0, 0, 128), (3, 1, 0, 0, passes)))
            rows = tuple(v2.vector_rows(pair, recipe))
            extra_positions = {band.first + 16 for band in draw.schedule.bands if band.level == 1}
            rows = tuple(replace(row, baseline=(F, []), child=(F, [])) if row.position in extra_positions
                         else row for row in rows)
            with self.subTest(passes=passes):
                observed = []
                stats = node_stats.paired_statistics(pair, rows, baseline_observations=observed)
                self.assertEqual(stats["D"], 0)
                self.assertEqual(observed, [v4.observed(i, 1, passes) for i in (0, 3)])
                for number in (0, 2):
                    node_stats.paired_statistics(replace(pair, number=number),
                                                 (replace(row, comparison=number) for row in rows),
                                                 baseline_observations=observed)
                    self.assertEqual(observed, [v4.observed(i, 1, passes) for i in (0, 3)])
                for broken, stage in ((rows[:-1], "row count"), (chain(rows, rows[-1:]), "row count"),
                                      (rows[:-1] + rows[-2:-1], "row order")):
                    with self.assertRaisesRegex(ValueError, stage):
                        node_stats.paired_statistics(pair, broken, baseline_observations=observed)
                    self.assertEqual(observed, [v4.observed(i, 1, passes) for i in (0, 3)])
                if passes == 11:
                    for index in (14, 15, 16):
                        position = draw.schedule.bands[1].first + index
                        neighbor = replace(rows[position], baseline=(F, []), child=(F, []))
                        observed = []
                        node_stats.paired_statistics(pair, rows[:position] + (neighbor,) + rows[position + 1:],
                                                     baseline_observations=observed)
                        self.assertEqual(tuple(sum(record.first_jobs) for record in observed),
                                         (11 + int(index < 16), 11))

    def test_retrieval_inputs_use_frozen_job_lengths(self):
        for enabled, scale, level, added in ((tuple(range(32)), 0, 0, 0), (tuple(range(32)), 4, 2, 5242880),
                                             (tuple(i for i in range(32) if i != 3), 2, 1, 0)):
            draw = v2.ArithmeticVectors.draw(enabled, scale, tuple((i, level) for i in enabled), bytes(32))
            base = capacity.delivery_positions(draw)
            with self.subTest(scale=scale, enabled=enabled):
                self.assertEqual(capacity.regular_delivery_positions(draw), base + added)


def checked_child(parent, controller, probes=(), *, book=None, difficulty=None):
    height = parent.height + 1
    return replace(parent, ids=parent.ids+(H("block-header", parent.id + u64(height)),),
                   times=parent.times+(parent.times[-1]+1,), work=parent.work+(8,), previous=parent,
                   book=parent.book if book is None else book, controller=controller, outcome_baseline=probes,
                   outcome_difficulty=parent.outcome_difficulty if difficulty is None else difficulty)


class BranchClock(TestCase):
    @classmethod
    def setUpClass(cls):
        class Fixture(p13.CheckedSettlement):
            pass

        Fixture.setUpClass()
        cls.addClassCleanup(Fixture.doClassCleanups)
        cls.helper = Fixture()
        cls.helper.setUp()

    def test_shadow_clock_uses_checked_branch_and_frozen_trials(self):
        fixture = self.helper.fixture
        registry = v4.rule_fixture.enabled()
        rows, deliveries = v4.shadow_inputs()
        book = self.helper.active.book.copy()
        book.exams.base = replace(book.exams.base, registry=registry)
        parent = replace(fixture.funded, book=book, model=Model(PRODUCTION), outcome_baseline=(),
                         outcome_difficulty=outcome.Difficulty(outcome.Plan.initial(registry), 1))
        windows = {row[0]: row for row in v4.SHADOW["windows"]}
        starts = {row[0]: row for row in v4.SHADOW["starts"]}
        frozen = {}
        expected_scores = []
        for row in rows:
            if row.height in starts:
                terms = replay.trial_context(parent, row.height, admission.RegistrationState({}, {}))
                frozen[row.height] = terms
                a, anchor, j, c, s, f, b, scale, exp, raised = starts[row.height]
                self.assertEqual((terms.trial.a, terms.trial.anchor_height, terms.trial.j, terms.trial.c,
                                  terms.trial.s, terms.trial.f, terms.trial.b), (a, anchor, j, c, s, f, b))
                self.assertEqual((terms.plan, terms.capacity.score), (outcome.Plan(scale, v4.levels(raised)), exp))
            delivery = deliveries.get(row.height, capacity.Delivery())
            clock = parent.controller.advance(v4.PARENT, row.height, delivery)
            candidate = checked_child(parent, clock, row.regular_baseline)
            before = (parent.outcome_difficulty, parent.outcome_baseline, parent.controller)
            with patch.object(replay.JobExecution, "generated_job", side_effect=AssertionError("close generated a job")):
                child = replay._update_outcome_difficulty(candidate)
            self.assertEqual((parent.outcome_difficulty, parent.outcome_baseline, parent.controller), before)
            if child.height in windows:
                _, _, start, end, exp, prior, scale, raised, _, _, _ = windows[child.height]
                self.assertEqual((child.controller.capacity.score, parent.outcome_plan().scale), (exp, prior))
                self.assertEqual(child.outcome_plan(), outcome.Plan(scale, v4.levels(raised)))
                self.assertEqual(child.outcome_difficulty.last_update, child.height)
                expected_scores.append(exp)
                if child.height == 744:
                    with self.assertRaisesRegex(ValueError, "outcome delivery window out of sequence"):
                        replay._update_outcome_difficulty(child)
                    self.assertEqual((start, end), (577, 720))
                    tip = replace(candidate.ancestor(end), outcome_baseline=None)
                    for height in range(end + 1, child.height + 1):
                        tip = replace(candidate.ancestor(height), previous=tip)
                    with patch.object(replay, "Price", side_effect=AssertionError("priced incomplete history")):
                        with self.assertRaisesRegex(consensus.Pending, "missing checked outcome history"):
                            replay._update_outcome_difficulty(tip)
                    self.assertEqual(replay._update_outcome_difficulty(candidate).outcome_plan(), child.outcome_plan())
            if child.height in frozen:
                child = replace(child, opened_trial=frozen[child.height])
            a = child.height - 17
            if a in frozen:
                self.assertIs(replay.landing(parent), frozen[a])
            parent = child
        self.assertEqual(expected_scores, [1, 2, 3, 4, 5, 4, 3, 4])
        self.assertEqual((frozen[744].plan.levels[8], frozen[745].plan.levels[8]), (0, 1))

    def test_scoring_limit_break_in_lag_and_same_boundary(self):
        registry = self.helper.active.book.exams.base.registry
        state = outcome.Difficulty(outcome.Plan(2, v4.ZERO), 1, 600)
        parent = checkpoint_at(self.helper.fixture.funded, 432, self.helper.active.book)
        parent = replace(parent, model=Model(PRODUCTION),
                         controller=capacity.Controller(height=432, capacity=capacity.Capacity(score=10),
                                                        pending=tuple(capacity.Observation(h, (0, 0, 0, 0))
                                                                      for h in range(289, 433))),
                         outcome_difficulty=state, outcome_baseline=())

        def branch(parent, change, limit, field):
            tip = parent
            for height in range(parent.height + 1, 1033):
                book, current = tip.book, tip.outcome_difficulty
                if height == change:
                    book = book.copy()
                    book.settings = dict(book.settings)
                    _, lo, hi, unit = book.settings[field]
                    book.settings[field] = limit, lo, hi, unit
                    current = tip.outcome_successor(book.exams.base, height, settings=book.settings)
                delivery = capacity.Delivery(score=2**65 if (height - 1) % 144 < 4 else 0)
                clock = tip.controller.advance(v4.PARENT, height, delivery)
                probes = (v4.observed(0, current.plan.levels[0]),)
                tip = replay._update_outcome_difficulty(checked_child(tip, clock, probes, book=book,
                                                                     difficulty=current))
            return tip

        # Begin this fixture at the previous already checked difficulty update.
        seed = parent
        for height in range(433, 601):
            delivery = capacity.Delivery(score=2**65 if (height - 1) % 144 < 4 else 0)
            clock = seed.controller.advance(v4.PARENT, height, delivery)
            seed = checked_child(seed, clock, (v4.observed(0),))
        parent = seed
        unchanged = branch(parent, 744, 65536, (6, "RevealBytes"))
        for switch in (720, 721, 722, 743, 744, 745):
            with self.subTest(height=switch):
                # The exam margin is compared, so a change breaks comparability at its height.
                changed = branch(parent, switch, 42949674, (5, "LossMargin"))
                at_close = changed.ancestor(744).outcome_difficulty
                self.assertEqual((at_close.last_update, at_close.plan.levels[0]), (744, int(switch > 744)))
                self.assertGreater(at_close.plan.scale, 0)
                self.assertEqual(changed.outcome_difficulty.comparable_since, switch)
                self.assertEqual(changed.outcome_plan().levels[0], int(switch <= 721 or switch > 744))
                # The consensus limit only prices work. Both windows stay eligible across a RevealBytes change.
                limit = branch(parent, switch, 65537, (6, "RevealBytes"))
                self.assertEqual((limit.ancestor(744).outcome_difficulty.last_update,
                                  limit.ancestor(744).outcome_plan().levels[0],
                                  limit.outcome_difficulty.comparable_since), (744, 1, 1))
                self.assertEqual(limit.outcome_plan(), unchanged.outcome_plan())
        for value in (65535, 65536, 65537):
            with self.subTest(reveal_bytes=value):
                changed = branch(parent, 744, value, (6, "RevealBytes"))
                self.assertEqual((changed.ancestor(744).outcome_plan().levels[0],
                                  changed.outcome_difficulty.comparable_since), (1, 1))
        # The new limit still prices every later update, including one at the change.
        with patch.object(replay, "Price", wraps=replay.Price) as price:
            branch(parent, 744, 65537, (6, "RevealBytes"))
        self.assertEqual([call.kwargs["reveal_bytes"] for call in price.call_args_list], [65537] * 3)
        unrelated = branch(parent, 744, 8193, (6, "BlockTx"))
        self.assertEqual((unrelated.ancestor(744).outcome_plan().levels[0],
                          unrelated.outcome_difficulty.comparable_since), (1, 1))
        self.assertEqual(parent.outcome_difficulty, state)

    def test_registry_switch_at_shifted_close_carries_disabled_level(self):
        active = self.helper.active
        registry = active.book.exams.base.registry
        families = list(registry.families)
        families[0] = replace(families[0], generator=2)
        families[3] = replace(families[3], enabled=False)
        families.append(outcome.Family(32, enabled=True))
        successor = outcome.Registry(families)
        book = active.book.copy()
        book.exams.base = replace(book.exams.base, registry=successor)
        initial = outcome.Plan(2, (0, 0, 0, 4) + (0,) * 28)
        pending = tuple(capacity.Observation(h, (capacity.POINT if h < 26 else 0, 0, 0, 0))
                        for h in range(18, 184))
        clock = capacity.Controller(183, capacity.Capacity(score=10), pending, origin=17)
        base = checkpoint_at(self.helper.fixture.funded, 168, active.book)
        for height in range(169, 184):
            base = replace(checkpoint_at(base, height, active.book), previous=base)
        base = replace(base, model=Model(PRODUCTION), controller=clock, outcome_baseline=(),
                       outcome_difficulty=outcome.Difficulty(initial, 18))
        for switch in (184, 185, 186):
            with self.subTest(switch=switch):
                parent = base
                for height in range(184, 187):
                    controller = parent.controller.advance(v4.PARENT, height)
                    if height == switch:
                        difficulty = parent.outcome_successor(book.exams.base, height, settings=book.settings)
                        candidate = checked_child(parent, controller, book=book, difficulty=difficulty)
                    else:
                        candidate = checked_child(parent, controller)
                    parent = replay._update_outcome_difficulty(candidate)
                    self.assertEqual(parent.controller.capacity.score, 10 if height == 184 else 11)
                    self.assertEqual(parent.outcome_plan().levels[3], 4)
                    if height == switch:
                        self.assertEqual(parent.outcome_plan(), outcome.Plan(0, initial.levels + (0,)))
                    if height == 185:
                        self.assertEqual(parent.outcome_difficulty.last_update, height)
                        self.assertEqual(parent.outcome_plan().scale == 0, switch == height)
                        self.assertEqual(tuple(o.height for o in parent.controller.pending), tuple(range(162, 186)))
                self.assertEqual(parent.outcome_difficulty.comparable_since, switch)
        self.assertEqual((base.controller.pending, base.outcome_plan()), (pending, initial))

        parent = clock.advance(v4.PARENT, 184)
        want = parent.advance(v4.PARENT, 185)
        for broken in (parent.pending[1:], (parent.pending[1],) + parent.pending[1:]):
            with self.assertRaisesRegex(consensus.Pending, "missing checked delivery history"):
                replace(parent, pending=broken).advance(v4.PARENT, 185)
            self.assertEqual(parent.advance(v4.PARENT, 185), want)

    def test_isolated_switch_at_10081_uses_existing_windows_and_frozen_starts(self):
        helper = self.helper
        fixture = helper.fixture
        posting = checkpoint_at(fixture.funded, 2001, fixture.funded.book)
        for height in range(2002, 2017):
            posting = replace(checkpoint_at(posting, height, posting.book), previous=posting)
        action, detached, _ = p1.proposal(helper.net, parent=posting, roster=fixture.roster)
        boundary, row = fixture.lock(posting, action, fixture.tokenizer | detached)
        self.assertEqual((row.activation, boundary.height), (10081, 10080))

        controller = capacity.Controller(capacity=capacity.Capacity(score=10))
        for height in range(1, 10080):
            work = 737280000000000000 if (height - 1) % 144 < 4 else 0
            controller = controller.advance(v4.PARENT, height, capacity.Delivery(score=work))
        prior = replace(boundary.previous, controller=controller, state=boundary.state)
        before = replay.replay(helper.net, prior, consensus.Body().encode(), producer=helper.producer,
                               resources=helper.resources).child
        controller = before.controller
        legacy = before.opened_trial
        self.assertEqual((legacy.policy, legacy.trial.a, legacy.trial.b), (0, 10080, 10097))
        activation = replay.checked_activation(helper.net, before, {})
        self.assertEqual(activation.transition.outcome, 0)
        tip = p14.active_rowless(helper, before, activation=activation).child
        self.assertIsNone(before.outcome_difficulty)
        self.assertIsNone(tip.opened_trial)
        self.assertEqual(tip.outcome_plan(), outcome.Plan.initial(fixture.roster))
        self.assertEqual(tip.controller.pending[:-1], before.controller.pending)
        self.assertEqual((tip.controller.origin, tip.controller.capacity.score, tip.outcome_baseline), (0, 10, ()))

        closes = {10104: (10081, 10, 1), 10248: (10225, 9, 2), 10392: (10369, 8, 4)}
        while tip.height < 10410:
            if tip.height + 1 in (10097, 10098):
                self.assertIsNone(replay.landing(tip))
            tip = p14.active_rowless(helper, tip).child
            if tip.height in closes:
                first, exponent, scale = closes[tip.height]
                self.assertEqual((tip.controller.pending[0].height, tip.controller.capacity.score,
                                  tip.outcome_plan().scale), (first, exponent, scale))
                self.assertEqual(tip.outcome_difficulty.last_update, tip.height)
        for start, landing, scale in v4.VECTORS["switch"]["starts"][1:]:
            frozen = tip.ancestor(start).opened_trial
            self.assertEqual((frozen.trial.a, frozen.trial.b, frozen.plan.scale), (start, landing, scale))
            self.assertIs(replay.landing(tip.ancestor(landing - 1)), frozen)
        self.assertEqual((before.height, before.controller, before.column.policy), (10080, controller, 0))
        self.assertIs(before.opened_trial, legacy)
