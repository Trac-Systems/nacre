import unittest
from dataclasses import replace
from fractions import Fraction

from reference.py.nacre_ref.capacity import delivery_positions
from reference.py.nacre_ref.admission import (
    check_intervening, finish_registrations, priority, select,
)
from reference.py.nacre_ref.catalog import Catalog, Entry, View
from reference.py.nacre_ref.edits import ADD_LAYER, Change
from reference.py.nacre_ref.exam import Draw
from reference.py.nacre_ref.ledger import Account
from reference.py.nacre_ref.model import HEAD, MAX_U64, PRODUCTION, Region
from reference.py.nacre_ref.nbe import H, V1, root, u64
from reference.py.nacre_ref.records import Records
from reference.py.nacre_ref.trials import (
    DrawTerms, MissingTrialData, TrialRules, check_delay, check_draw,
    check_expected_landing, check_layout_age, decode_delay, encode_delay,
    landing_start, open_trial, registering_starts,
)
from reference.py.tests.test_admission import NET, context, declaration, digest, enroll_at, record


def delay_fixture(height, block, segments=2, steps=3):
    domain = V1 + NET + u64(height)
    point = H("draw-input", domain + block)
    ends = []
    for _ in range(segments):
        for _ in range(steps):
            point = H("draw-step", V1 + point)
        ends.append(point)
    return tuple(ends), H("seed", domain + point)


def chosen(state, ctx, records, parent=None, *, seed=None):
    ids = tuple(row.id for row in records)
    return select(state.live, ids, seed or digest(777), root(ids), ctx, 8, parent, live=ctx.capacity, last_structure=0)


class TrialTests(unittest.TestCase):
    def test_schedule_burial_layout_flush_and_pipeline(self):
        for start, expected in ((1, (0, 2, 5, 8, 18)), (2, (1, 3, 6, 9, 19)),
                                 (3, (2, 4, 7, 10, 20))):
            trial = open_trial(start, 0)
            self.assertEqual((trial.anchor_height, trial.c, trial.s, trial.f, trial.b), expected)
        self.assertEqual(tuple(registering_starts(2, 0)), (1, 2))
        self.assertEqual(tuple(registering_starts(18, 0, transition=True)), ())
        self.assertIsNone(landing_start(17, 0))
        self.assertEqual(landing_start(18, 0), 1)
        self.assertIsNone(landing_start(18, 7))
        self.assertEqual(landing_start(25, 7), 8)
        self.assertEqual(open_trial(19, 18).b, 36)
        self.assertEqual(open_trial(20, 19).b, 37)
        self.assertEqual((open_trial(101, 100).b, open_trial(119, 118).b), (118, 136))
        for height in range(19, 36):
            with self.assertRaisesRegex(ValueError, "stale structural"):
                check_layout_age(open_trial(landing_start(height, 0), 0), 18)
        check_layout_age(open_trial(landing_start(36, 0), 0), 18)
        with self.assertRaisesRegex(ValueError, "trial deadline"):
            open_trial(MAX_U64 - 17, 0)
        self.assertEqual(open_trial(MAX_U64 - 117, 0).b + 100, MAX_U64)
        self.assertEqual([open_trial(101 + 18*j, 100).j for j in range(4)], [0, 1, 2, 3])
        self.assertEqual(tuple(a for a in range(1, 19) if open_trial(a, 0).f - 1 <= 17), tuple(range(1, 12)))
        rules = TrialRules(length=20, register=3, exam_delay=3, burial=4)
        trial = open_trial(2, 0, rules)
        self.assertEqual((trial.c, trial.s, trial.f, trial.b), (4, 8, 13, 21))
        intervals = 86400 // 600
        self.assertEqual((intervals, intervals // 18, intervals - 17, intervals - 18, 18 + 24),
                         (144, 8, 127, 126, 42))
        for k, handoffs, lost, seconds in ((1, 144, 18, 600), (64, 9216, 1152, Fraction(75, 8)),
                                           (4096, 589824, 73728, Fraction(75, 512))):
            self.assertEqual((intervals*k, 18*k, Fraction(600, k)), (handoffs, lost, seconds))
        self.assertEqual(round(10000 * Fraction(99, 100)**18), 8345)

    def test_derived_draw_and_exact_delay_encoding(self):
        view = View(Catalog(Records()))
        trial, anchor, block = open_trial(1, 0), digest(0), digest(5)
        ends, seed = delay_fixture(trial.s, block)
        draw = Draw(seed, view)
        terms = DrawTerms(anchor, 1, 0, trial.s, block, seed, view.id, draw.id)
        self.assertEqual(len(draw.jobs), 1544)
        self.assertEqual(sum(len(data) for kind, _, data in draw.jobs if kind < 7), 273280)
        self.assertLessEqual(delivery_positions(draw), 404352)
        self.assertGreater(delivery_positions(draw), 273280)
        self.assertEqual(len(encode_delay((digest(0),) * 1024)), 32772)
        self.assertEqual(len(encode_delay((digest(0),) * 4)), 131)
        self.assertEqual(1024 * 16777216, 17179869184)
        self.assertEqual(decode_delay(encode_delay(ends), segments=2), ends)
        self.assertEqual(check_delay(NET, 5, block, ends, segments=2, steps=3), seed)
        with self.assertRaisesRegex(ValueError, "delay end"):
            check_delay(NET, 5, block, ends[::-1], segments=2, steps=3)
        with self.assertRaisesRegex(ValueError, "delay segments"):
            decode_delay(encode_delay(ends), segments=3)
        with self.assertRaisesRegex(ValueError, "draw burial"):
            check_draw(trial, anchor, NET, 6, block, view, ends, terms, segments=2, steps=3)
        with self.assertRaises(MissingTrialData):
            check_draw(trial, anchor, NET, 7, None, view, ends, terms, segments=2, steps=3)
        self.assertEqual(check_draw(trial, anchor, NET, 7, block, view, ends, terms,
                                    segments=2, steps=3).id, draw.id)
        changed_block = digest(505)
        changed_ends, changed_seed = delay_fixture(5, changed_block)
        with self.assertRaisesRegex(ValueError, "ancestry"):
            check_draw(trial, anchor, NET, 17, changed_block, view, changed_ends, terms, segments=2, steps=3)
        with self.assertRaisesRegex(ValueError, "changed draw"):
            check_draw(trial, anchor, NET, 17, changed_block, view, changed_ends,
                       replace(terms, draw_block=changed_block, seed=changed_seed), segments=2, steps=3)
        novel = Entry(digest(999), digest(998), view.entries[0][0].data)
        switched = View(view, ((digest(997), 0, novel),))
        with self.assertRaisesRegex(ValueError, "seed or view"):
            check_draw(trial, anchor, NET, 17, block, switched, ends, terms, segments=2, steps=3)
        with self.assertRaisesRegex(ValueError, "changed draw"):
            check_draw(trial, anchor, NET, 17, block, switched, ends, replace(terms, view=switched.id),
                       segments=2, steps=3)
        self.assertEqual(check_draw(trial, anchor, NET, 17, block, view, ends, terms,
                                    segments=2, steps=3).id, draw.id)

    def test_three_groups_and_checked_parent_replacement(self):
        uctx, vctx, wctx = (context(a, reset=0) for a in (1, 2, 3))
        x, y, z = (digest(i) for i in (100, 101, 102))
        u = record(uctx, digest(1), digest(10))
        v = record(vctx, digest(2), digest(11), expected=x)
        w = record(wctx, digest(3), digest(12), expected=y)
        start_u = enroll_at(1, (u,), {1: uctx}, uctx.snapshot)
        start_v = enroll_at(2, (v,), {2: vctx}, start_u.state)
        start_w = enroll_at(3, (w,), {3: wctx}, start_v.state)
        state = start_w.state
        self.assertEqual(tuple(row.commit.id for row in state.live), (u.id, v.id, w.id))
        self.assertEqual(len(chosen(state, uctx, (u,))), 1)
        self.assertEqual(len(chosen(state, vctx, (v,), x)), 1)
        self.assertEqual(len(chosen(state, wctx, (w,), y)), 1)
        for ctx, child, replacement in ((vctx, v, digest(444)), (wctx, w, z)):
            with self.assertRaisesRegex(ValueError, "parent-result"):
                chosen(state, ctx, (child,), replacement)
            with self.assertRaises(MissingTrialData):
                chosen(state, ctx, (child,))
        for h, row in ((18, u), (19, v), (20, w)):
            state, forfeits = finish_registrations(state, h)
            self.assertEqual([entry.commit.id for entry in forfeits], [row.id])
        self.assertEqual(state.live, ())

        batch = enroll_at(2, (u, v), {1: uctx, 2: vctx}, uctx.snapshot)
        self.assertCountEqual([row.commit.id for row in batch.registered], [u.id, v.id])
        plays_at_one = replace(u, expected=x)
        self.assertEqual(len(enroll_at(1, (plays_at_one,), {1: uctx}, uctx.snapshot).registered), 1)

    def test_competing_children_and_structural_path(self):
        uctx, vctx = context(1), context(2)
        u = record(uctx, digest(1), digest(101))
        state = enroll_at(1, (u,), {1: uctx}, uctx.snapshot).state
        expected = digest(20)
        candidates = []
        for i in range(3):
            use = Region(PRODUCTION.ordinals[HEAD], ((0, 1), (i, i + 1)))
            candidates.append(record(vctx, digest(2+i), digest(102+i), declaration(1, (use,)),
                                     expected=None if i == 2 else expected))
        first, second, independent = candidates
        result = enroll_at(2, candidates, {2: vctx}, state)
        self.assertEqual(len(chosen(result.state, vctx, (first,), expected)), 1)
        self.assertEqual(len(chosen(result.state, vctx, (second,), expected)), 1)
        by_id = {entry.commit.id: entry for entry in result.registered}

        def seed_for(a, b):
            return next(seed for seed in map(digest, range(256))
                        if priority(by_id[a.id], seed) < priority(by_id[b.id], seed))

        for a, b in ((first, second), (second, first), (independent, first)):
            with self.assertRaisesRegex(ValueError, "parent position"):
                chosen(result.state, vctx, (a, b), expected, seed=seed_for(a, b))
        extended = chosen(result.state, vctx, (first, independent), expected, seed=seed_for(first, independent))
        self.assertEqual(len(extended), 2)
        with self.assertRaisesRegex(ValueError, "parent-result"):
            check_expected_landing(digest(21), 0, digest(22))

        check_expected_landing(expected, 0, expected)
        with self.assertRaisesRegex(ValueError, "stale structural anchor"):
            check_layout_age(vctx.trial, 18)
        self.assertEqual(open_trial(19, 18).b, 36)
        self.assertEqual(open_trial(20, 19).b, 37)
        grown = Change(ADD_LAYER).transform(PRODUCTION)
        grown_head = Region(grown.ordinals[HEAD], ((0, 1), (10, 11)))
        neutral = record(vctx, digest(30), digest(31), declaration(1, (grown_head,), (Change(ADD_LAYER),), True),
                         expected=expected)
        admitted = enroll_at(2, (neutral,), {2: vctx}, state)
        self.assertEqual(len(chosen(admitted.state, vctx, (neutral,), expected)), 1)
        check_intervening(admitted.registered[0].locks, (state.live[0].locks,))
        with self.assertRaisesRegex(ValueError, "stale structural anchor"):
            check_layout_age(open_trial(3, 0), 19)
        absent_region = Region(len(PRODUCTION.layout), ((0, 1),))
        impossible = replace(neutral, declared=declaration(1, (absent_region,)))
        self.assertEqual(len(enroll_at(2, (impossible,), {2: vctx}, state).skipped), 1)
        interrupted, _ = finish_registrations(admitted.state, 10, transition=True)
        self.assertEqual(interrupted.live, ())
        self.assertIsNone(landing_start(19, 10))

    def test_long_path_allows_fresh_attempts_after_miss(self):
        state = context(1).snapshot
        parent = None
        for start in range(1, 19):
            ctx = context(start)
            row = record(ctx, digest(start), digest(start + 100), expected=parent)
            result = enroll_at(start, (row,), {start: ctx}, state)
            self.assertEqual(len(result.registered), 1)
            state = result.state
            parent = digest(start + 200)
        ctx18, ctx19 = context(18), context(19)
        first = state.live[0].commit
        skipped = enroll_at(18, (record(ctx18, first.author, digest(190)),), {18: ctx18}, state)
        self.assertEqual(len(skipped.skipped), 1)
        late = record(ctx18, digest(51), digest(1001), expected=digest(217))
        fresh = record(ctx19, digest(52), digest(1002), expected=parent)
        contexts = {18: ctx18, 19: ctx19}
        fork, forfeits = finish_registrations(state, 18)
        self.assertEqual(len(forfeits), 1)
        result = enroll_at(19, (late, fresh), contexts, fork)
        self.assertEqual((result.burned, len(result.registered)), (0, 2))
        restored, _ = finish_registrations(state, 18, (first.id,))
        recovered = enroll_at(19, (late, fresh), contexts, restored)
        self.assertEqual(recovered.registered, result.registered)
        for ctx, row in ((ctx18, late), (ctx19, fresh)):
            with self.assertRaisesRegex(ValueError, "parent-result"):
                chosen(recovered.state, ctx, (row,), digest(201))
            self.assertEqual(len(chosen(recovered.state, ctx, (row,), row.expected)), 1)
        retry = record(ctx19, first.author, digest(1003))
        self.assertEqual(len(enroll_at(19, (retry,), contexts, fork).registered), 1)

    def test_paid_path_sponsor_no_refund_and_enrollment_undo(self):
        accounts = {digest(i): Account(1100) for i in (1, 3, 9)}
        state = context(101, accounts.items()).snapshot
        start_state = state
        parent = None
        burns = []
        for a, author in enumerate((1, 2, 3), 101):
            ctx = context(a, accounts.items(), reset=100)
            row = record(ctx, digest(author), digest(10 + author), expected=parent,
                         payer=digest(9) if author == 2 else None)
            before = state
            result = enroll_at(a, (row,), {a: ctx}, state)
            burns.append(result.burned)
            state = result.state
            parent = digest(20 + author)
        self.assertEqual(sum(burns), 3300)
        self.assertNotIn(digest(2), state.accounts)
        self.assertEqual(tuple(state.accounts[digest(i)].balance for i in (1, 9, 3)), (0, 0, 0))
        self.assertEqual(tuple(start_state.accounts[digest(i)].balance for i in (1, 9, 3)), (1100, 1100, 1100))
        self.assertEqual(before.accounts[digest(3)].balance, 1100)
        self.assertEqual(enroll_at(103, (row,), {103: ctx}, before).burned, 1100)
        for h in (118, 119, 120):
            state, forfeits = finish_registrations(state, h)
            self.assertEqual(len(forfeits), 1)
        self.assertEqual(sum(account.balance for account in state.accounts.values()), 0)
