"""Deterministic work, resource ceilings and staged migration."""
from dataclasses import fields, replace
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import call, patch

from reference.py.nacre_ref import admission, capacity, outcome, parameters, replay, staging, upgrade
from reference.py.nacre_ref.consensus import Pending, item_total, package_length
from reference.py.nacre_ref.edits import ADD_LAYER, ALLOCATE, CLEAR, ENABLE, GROW, Change
from reference.py.nacre_ref.ledger import Ledger
from reference.py.nacre_ref.model import HEAD, Model, PRODUCTION, Region
from reference.py.nacre_ref.nbe import MAX_U64, MAX_U128, Z, varint
from reference.py.nacre_ref.network import Parent, state
from reference.py.nacre_ref.node_price import OUTCOME_BUILD, OUTCOME_CHECK, ScheduledPrice
from reference.py.nacre_ref.node_stream import part_count, row_bounds
from reference.py.nacre_ref.scorer import Work
from reference.py.tests.test_admission import declaration
from reference.py.tests.test_node_price_vectors import VECTORS, counts_for, endpoint_work, roster, schedule_for

UNIT = 720000000000000
BYTE_UNIT = 1048576
POSITION = 1073741824


class ProductionPrices(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = endpoint_work()

    def test_exact_context_sums_and_warm_cache_width_checks(self):
        checkpoints = (1, 2, 2047, 2048, 2049, 2050, 2051, 2052, 2053, 1048575, 1048576)
        for name in ("tiny", "launch"):
            work = self.work[name]
            base, pool, attend = VECTORS["layouts"][name][:3]
            total, previous = 0, 0
            for n in checkpoints:
                total += sum(base + pool * (l // 4) + attend * (4 * min(512, l // 4) + l % 4)
                             for l in range(previous + 1, n + 1))
                self.assertEqual(work.prefix(n), total)
                previous = n
            for invalid in (-1, 0, 1.0, True, 1048577):
                with self.subTest(layout=name, invalid=invalid):
                    with self.assertRaises(ValueError):
                        work.prefix(invalid)
            self.assertEqual(work.prefix(1048576), total)

    def test_allocated_router_rows_and_bypassed_layers_keep_their_price(self):
        launch = self.work["launch"]
        added = Change(ALLOCATE, 3, 32).transform(PRODUCTION)
        disabled = Work(Model(added))
        enabled = Work(Model(Change(ENABLE, 3, 32).transform(added)))
        self.assertEqual(disabled.base - launch.base, PRODUCTION.configs[3].h + 1)
        self.assertGreater(disabled.cold, launch.cold)
        self.assertEqual((disabled.panel(), disabled.service(32767)), (enabled.panel(), enabled.service(32767)))
        bypassed = Change(ADD_LAYER).transform(PRODUCTION)
        active = Change(CLEAR, PRODUCTION.n).transform(bypassed)
        self.assertEqual(Work(Model(bypassed)).panel(), Work(Model(active)).panel())

    def test_packing_matrix_and_scale_search_without_jobs(self):
        for layout, mode, r, k, rows, factor, panel, size, slots in VECTORS["matrix"]:
            with self.subTest(layout=layout, mode=mode, r=r, factor=factor):
                schedule = schedule_for(r, factor, mode)
                work = self.work[layout]
                cap = capacity.Capacity(score=k.bit_length() - 1)
                service = work.service(32767)
                with patch.object(outcome.Schedule, "job", side_effect=AssertionError("expanded job")), \
                        patch.object(work, "position", side_effect=AssertionError("expanded context")):
                    quote = ScheduledPrice(work, schedule, effective=cap)
                    limits = quote.limits(cap, service)
                    self.assertEqual((schedule.rows, quote.worst, limits.slots), (rows, (panel, size), slots))
                    self.assertEqual(max((band.factor for band in schedule.bands), default=1), factor)
                    if r:
                        registry = roster(mode)
                        levels = tuple(0 if mode == "mixed" and family.id == 3 else outcome.FACTORS.index(factor)
                                       for family in registry.families)
                        counts = counts_for(registry, outcome.Plan(r, levels))
                        prior = r // 2
                        fit = outcome.Price(work, quote.small, service, exponent=cap.score)
                        self.assertEqual(fit.scale(counts, prior), r)
                        if mode == "all":
                            fit = outcome.Price(work, quote.small, service, exponent=cap.score - 1)
                            self.assertLess(fit.scale(counts, prior), r)
                legacy = capacity.score_limits(cap, cap, quote.small, service)
                self.assertEqual((limits.regular, limits.block), (legacy.regular, legacy.block))

    def test_launch_and_maximum_allowances(self):
        launch = self.work["launch"]
        for r, factor, jobs, input_ids, output_ids, factor_sum, build in (
                (1, 1, (496, 64), 778240, 71680, 560, 75161927680),
                (8192, 126, (4063232, 524288), 404834222080, 37287362560, 291307520, 39098633483714560)):
            with self.subTest(scale=r):
                schedule = schedule_for(r, factor)
                by_class = tuple(sum(b.quota for b in schedule.bands if b.family.class_ == c) for c in (0, 1))
                factors = sum(b.factor * b.quota for b in schedule.bands)
                self.assertEqual((by_class, factors), (jobs, factor_sum))
                self.assertEqual(sum(b.quota * b.input_ids for b in schedule.bands), input_ids)
                self.assertEqual(sum(b.quota * b.output_ids for b in schedule.bands), output_ids)
                self.assertEqual((factors * OUTCOME_BUILD, factors * OUTCOME_CHECK), (build, build))
        quote = ScheduledPrice(launch, schedule, effective=capacity.Capacity(score=34))
        self.assertEqual(tuple(sum(b.quota for b in schedule.bands if b.factor == f) for f in (1, 126)),
                         (2293760, 2293760))
        self.assertEqual((row_bounds(schedule), quote.worst[1]), ((224852600, 298496244088), 298496309680))
        self.assertEqual(BYTE_UNIT * (1 << 34) // quote.worst[1], 60350)
        self.assertEqual(quote.limits(quote.effective, launch.service(32767)).slots, 15981)
        first = schedule_for(1, 1)
        panel, envelope = ScheduledPrice(launch, first).worst
        self.assertEqual(capacity.work_charge((panel, panel), 8666), (2574198603905024,) * 2)
        rows = envelope - 65536 - 56
        body = 2 + 1 + 101802 + 1 + 1 + 1 + 32989 + 3667 + len(varint(first.rows)) + rows
        package = package_length(body, 2199737025, 4294967296, MAX_U64)
        self.assertEqual((rows, body, package, part_count(package)), (677768, 816234, 2200553259, 2099))

    def test_actual_stored_prefixes_and_three_regular_endpoints(self):
        graded = (256, 200, 17)
        schedule = schedule_for(1, 1)
        live, start = capacity.Capacity(4), capacity.Capacity(3)
        effective = live.for_landing(start)
        before, after = self.work["launch"], self.work["wider_residual"]
        quotes = [ScheduledPrice(work, schedule, effective=effective) for work in (before, after, before)]
        for quote in quotes:
            work = quote.work
            actual_graded = sum(work.position(i) for length in graded for i in range(1, length + 1))
            self.assertEqual(quote.actual(iter(graded)),
                             quote.worst[0] - 512 * work.prefix(256) + actual_graded)
        prices = tuple(quote.actual(graded) for quote in quotes)
        self.assertEqual(prices[0], prices[2])
        self.assertNotEqual(prices[0], prices[1])
        limits = quotes[0].limits(live, before.service(32767))
        self.assertEqual((limits.slots, limits.regular, limits.block), (3, 8 * UNIT, 16 * UNIT))
        service = after.service(14)
        bounty = before.bounty_reserve() + after.bounty_reserve()
        filing = sum(quote.dispute(schedule.bands[-1])[0] for quote in quotes[:2])
        wanted = sum(prices) + 2 * POSITION
        self.assertEqual(capacity.check_work_limits(limits, iter(prices), 2, iter((bounty, service, filing))),
                         (wanted, wanted + bounty + service + filing))
        self.assertEqual(capacity.check_work_limits(limits, (), 0, (bounty, service, filing)),
                         (0, bounty + service + filing))
        # A migration occupies the block budget even on failure. Its two panels
        # and changed positions are auxiliary charges in replay.
        migration = tuple(sum(work.panel().values()) for work in (before, after))
        self.assertEqual(capacity.check_work_limits(limits, (), 0, (*migration, filing), other_positions=2),
                         (0, sum(migration) + filing + 2 * POSITION))
        for limit, check in (
                (limits.regular, lambda n: capacity.check_work_limits(limits, (prices[0], n - prices[0]), 0)),
                (limits.block, lambda n: capacity.check_work_limits(limits, prices, 2, (n - wanted,)))):
            for value in (limit - 1, limit, limit + 1):
                with self.subTest(limit=limit, value=value):
                    if value > limit:
                        with self.assertRaisesRegex(ValueError, "score budget"):
                            check(value)
                    else:
                        self.assertEqual(check(value)[1], value)
            self.assertEqual(check(limit)[1], limit)

    def test_samples_and_single_disputes_charge_one_load(self):
        for layout, r, level, _, _, _, total in VECTORS["samples"]:
            quote = ScheduledPrice(self.work[layout], schedule_for(r, outcome.FACTORS[level]))
            self.assertEqual(2 * quote.sample(), total)
        for layout, n, factor, a, pair, j in VECTORS["endpoints"]:
            work = self.work[layout]
            scale = 1 if factor == 1 else 2
            schedule = schedule_for(scale, factor)
            band = next(b for b in schedule.bands if b.factor == factor and b.input_ids == n)
            quote = ScheduledPrice(work, schedule)
            production, local = quote.dispute(band)
            self.assertEqual((production - work.cold, 2 * production, local - 500 * work.packed_bytes),
                             (a, pair, j))
            if (layout, n, factor) == ("launch", 8192, 1):
                self.assertEqual(2 * local, 4259279603712)

    def test_zero_slots_frozen_registration_exponents_and_promised_floor(self):
        work = self.work["launch"]
        schedule = schedule_for(2, 2)
        start = capacity.Capacity(5, 2, 3, 4)
        cut = capacity.Capacity(0, 1, 4, 1)
        promise = UNIT + 1
        service = work.service(32767)
        anchor = ScheduledPrice(work, schedule, effective=start)
        landed = ScheduledPrice(work, schedule, effective=cut.for_landing(start))
        self.assertEqual((anchor.limits(start, service).slots, landed.limits(cut, service, promise).slots), (5, 0))
        self.assertEqual((landed.limits(cut, service, promise).regular, landed.limits(cut, service, promise).block),
                         (promise, promise))
        grown = capacity.Capacity(6, 3, 5, 5)
        restored = ScheduledPrice(work, schedule, effective=grown.for_landing(start))
        self.assertEqual(restored.limits(grown, service).slots, 5)
        body, block = capacity.byte_limits(cut.for_landing(start), (start.registrations, cut.registrations))
        self.assertEqual((body, block), (336592896, 8926593024))
        for size in (BYTE_UNIT - 1, BYTE_UNIT, BYTE_UNIT + 1):
            reveal = size - 80248 - 56
            zero = ScheduledPrice(work, schedule_for(0, 1), reveal_bytes=reveal)
            self.assertEqual(zero.limits(capacity.Capacity(), service).slots, int(size <= BYTE_UNIT))

    def test_duplicate_band_cannot_replace_an_equal_quota(self):
        work = self.work["launch"]
        clean = schedule_for(1, 1)
        first, second, *rest = clean.bands
        self.assertEqual(first.quota, second.quota)
        duplicate = replace(clean, bands=(first, replace(first, first=second.first), *rest))
        self.assertEqual(item_total(clean.rows, 2, 0), item_total(duplicate.rows, 2, 0))
        want = ScheduledPrice(work, clean).worst
        with patch.object(work, "panel", side_effect=AssertionError("layout pricing before band validation")):
            with self.assertRaisesRegex(ValueError, "outcome band order"):
                ScheduledPrice(work, duplicate)
        self.assertEqual(ScheduledPrice(work, clean).worst, want)


class Limits(TestCase):
    def test_high_exponents_and_overflow_neighbors(self):
        for e in (95, 96, 97, 127, 128, 129, MAX_U64 - 1, MAX_U64):
            with self.subTest(e=e):
                live = capacity.Capacity(e, e, e, e)
                limits = capacity.edit_limits(live)
                self.assertEqual(limits.payload, min(MAX_U128, 1 << (32 + min(e, 128))))
                self.assertEqual(limits.values, min(MAX_U128, 1 << (30 + min(e, 128))))
                self.assertEqual(limits.rank, (1 << 32) - 1)
                power = 1 << min(e, 128)
                body = 33554432 + power * (1048576 + 16777216)
                block = 65536 + body + power * 4294967296
                self.assertEqual(capacity.byte_limits(live, (e,)), (min(body, MAX_U128), min(block, MAX_U128)))
        for value in (-1, 0, 1, MAX_U64 - 1, MAX_U64, MAX_U64 + 1, 1.0):
            if type(value) is int and 0 <= value <= MAX_U64:
                self.assertEqual(capacity.Capacity(score=value).score, value)
            else:
                with self.assertRaisesRegex(ValueError, "capacity exponent"):
                    capacity.Capacity(score=value)
        max_positions = MAX_U128 // POSITION
        for n in (max_positions - 1, max_positions, max_positions + 1):
            with self.subTest(positions=n):
                if n <= max_positions:
                    self.assertEqual(capacity.work_charge((), 0, other_positions=n), (0, n * POSITION))
                else:
                    with self.assertRaisesRegex(ValueError, "work overflow"):
                        capacity.work_charge((), 0, other_positions=n)
        for work in (MAX_U128 - 1, MAX_U128, MAX_U128 + 1):
            if work <= MAX_U128:
                self.assertEqual(capacity.work_charge((), 0, (work - 1, 1)), (0, work))
            else:
                with self.assertRaisesRegex(ValueError, "work overflow"):
                    capacity.work_charge((), 0, (work - 1, 1))
        large = capacity.Capacity(score=MAX_U64)
        work = capacity.layout_work(PRODUCTION)
        quote = ScheduledPrice(work, schedule_for(8192, 126), effective=large)
        self.assertEqual(quote.limits(large, work.service(32767)), capacity.ScoreLimits(MAX_U64, MAX_U128, MAX_U128))
        for value in (MAX_U128 - 1, MAX_U128, MAX_U128 + 1):
            service = value - 2 - POSITION
            if value <= MAX_U128:
                self.assertEqual(capacity.keep(1, service), value)
            else:
                with self.assertRaisesRegex(ValueError, "work overflow"):
                    capacity.keep(1, service)

    def test_per_edit_and_sum_limits_including_structural_and_source(self):
        limits = capacity.edit_limits(capacity.Capacity(0, 1, 2, 3))
        for field in fields(admission.Usage):
            name = field.name
            limit = getattr(limits, "cells" if name == "source_cells" else name)
            maximum = name in ("source_cells", "rank")
            partial = admission.Usage(**{name: 1})
            for value in (limit - 1, limit, limit + 1):
                with self.subTest(field=name, value=value):
                    own = admission.Usage(**{name: value})
                    if value <= limit:
                        self.assertEqual(admission.Usage().add(own, limits), own)
                    else:
                        with self.assertRaisesRegex(ValueError, "accepted " + name):
                            admission.Usage().add(own, limits)
                    add = admission.Usage(**{name: value - (0 if maximum else 1)})
                    if value <= limit:
                        self.assertEqual(partial.add(add, limits), own)
                    else:
                        with self.assertRaisesRegex(ValueError, "accepted " + name):
                            partial.add(add, limits)
                    self.assertEqual(getattr(partial, name), 1)

    def test_historical_service_exact_window_and_pending_retry(self):
        work = endpoint_work()
        launch, large = work["launch"], work["large"]
        for count in (15, 16, 17):
            layouts = [launch] * (count - 1) + [large]
            self.assertEqual(capacity.historical_service(iter(layouts), count - 1),
                             (large if count <= 16 else launch).service(32767))
        exact = [launch] * 15 + [large]
        with self.assertRaisesRegex(ValueError, "missing historical service"):
            capacity.historical_service(iter(exact[:-1]), 15)
        with self.assertRaisesRegex(Pending, "missing historical service"):
            capacity.historical_service(iter(exact[:8] + [None] + exact[9:]), 15)
        self.assertEqual(capacity.historical_service(iter(exact), 15), large.service(32767))

    def test_each_growing_prefix_and_small_panel_after_decay(self):
        work = endpoint_work()
        schedule = schedule_for(1, 1)
        effective = capacity.Capacity(score=3, data=3, positions=3)
        changes = (Change(GROW, value=768, axis=0), Change(GROW, value=1024, axis=0))
        first = changes[0].transform(PRODUCTION)
        child = changes[1].transform(first)
        region = Region(child.ordinals[HEAD], ((0, 1), (0, 1)))
        declared = declaration(1, (region,), changes, capacity=effective)
        limits = capacity.edit_limits(effective)
        parent = MigrationPrices.parent(Model(PRODUCTION), live=effective)
        terms = SimpleNamespace(policy=True, schedule=lambda: schedule,
                                admission=SimpleNamespace(reveal_bytes=65536))
        quote = ScheduledPrice(capacity.layout_work(child), schedule, effective=effective)
        protected = max(work["launch"].service(32767), quote.work.service(32767))
        threshold = 2 * quote.worst[0] + POSITION + protected
        for ceiling in (threshold - 1, threshold, threshold + 1):
            check = replay.growing_prefix_check(parent, effective, capacity.ScoreLimits(1, ceiling, ceiling), terms)
            visited = []

            def forward(profile):
                visited.append(profile.h)
                return check(profile)

            if ceiling < threshold:
                with self.assertRaisesRegex(ValueError, "forward work"):
                    admission.preflight_declaration(declared, PRODUCTION, 1, limits, forward)
            else:
                locks, _ = admission.preflight_declaration(declared, PRODUCTION, 1, limits, forward)
                self.assertEqual(locks.profile, child)
            self.assertEqual(visited, [768, 1024])

        large = work["large"]
        effective = capacity.Capacity(score=9)
        quote = ScheduledPrice(large, schedule, effective=effective)
        service = large.service(32767)
        small_reserve = 2 * quote.small + POSITION + service
        self.assertGreater(small_reserve, UNIT)
        self.assertEqual(capacity.check_forward(quote.small, service, service + 1, UNIT * 512,
                                                replay.shortest_field(large.p)), small_reserve)
        parent = MigrationPrices.parent(Model(large.p), live=effective)
        score = capacity.ScoreLimits(1, UNIT * 512, UNIT * 512)
        for size in (BYTE_UNIT * 512 - 1, BYTE_UNIT * 512, BYTE_UNIT * 512 + 1):
            with self.subTest(size=size):
                terms.admission.reveal_bytes = size - row_bounds(schedule)[1] - 56
                forward = replay.growing_prefix_check(parent, effective, score, terms)
                if size > BYTE_UNIT * 512:
                    with self.assertRaisesRegex(ValueError, "forward representation"):
                        forward(large.p)
                else:
                    forward(large.p)

    def test_minimal_forward_intake_edges(self):
        limits = capacity.edit_limits(capacity.Capacity())
        for field, minimum in (("positions", 1), ("raw", 24), ("payload", 76), ("operations", 1),
                               ("uses", 1), ("declaration", 40), ("cells", 1), ("values", 1)):
            for value in (minimum - 1, minimum, minimum + 1):
                with self.subTest(field=field, value=value):
                    self.assertEqual(capacity.forward_intake(replace(limits, **{field: value}), 12),
                                     value >= minimum)
        self.assertEqual([capacity.forward_intake(limits, 12, text_bytes=n) for n in (3, 4, 5)],
                         [False, True, True])


class MigrationPrices(TestCase):
    @staticmethod
    def parent(model, *, plan=None, settings=None, live=capacity.Capacity()):
        registry = roster("all") if plan is not None else None
        book = Ledger(exams=SimpleNamespace(base=SimpleNamespace(registry=registry)))
        book.settings = settings
        rules = staging.capacity_rules(settings or parameters.defaults())
        return SimpleNamespace(model=model, book=book, height=0,
                               ancestor=lambda h: SimpleNamespace(model=model),
                               controller=capacity.Controller(capacity=live, rules=rules), outcome_plan=lambda: plan)

    def test_posting_migration_at_first_enablement(self):
        registry = roster("all")
        self.check_posting_migration(None, None, registry, outcome.Plan(0, (0,) * 32))

    def test_posting_migration_with_existing_plan(self):
        registry = roster("all")
        plan = outcome.Plan(2, (1,) + (0,) * 31)
        installed = outcome.Registry((*registry.families, outcome.Family(32, enabled=True)))
        self.check_posting_migration(registry, plan, installed, outcome.Plan(0, plan.levels + (0,)))

    def check_posting_migration(self, old_registry, old_plan, registry, plan):
        model = Model(PRODUCTION)
        blocks = PRODUCTION.configs
        candidate = Model(PRODUCTION.reconfigure((*blocks[:-1], replace(blocks[-1], width=11264))))
        old_base = SimpleNamespace(id=Z, registry=old_registry)
        checked_catalogs = []
        old_book = Ledger(exams=SimpleNamespace(base=old_base, pending={}, check_base=checked_catalogs.append))
        old_book.settings = parameters.inventory(active=old_registry is not None)
        difficulty = outcome.Difficulty(old_plan, 0) if old_plan is not None else None
        live = capacity.Capacity(score=5)
        controller = capacity.Controller(capacity=live, rules=staging.capacity_rules(old_book.settings))
        parent = Parent((Z,), (0,), (0,), model, state(None, Z, 0, {}, 0), old_book, Z,
                        controller=controller, outcome_difficulty=difficulty)
        self.assertEqual(parent.outcome_plan(), old_plan)

        catalog = SimpleNamespace(id=b"\x01" * 32, registry=registry)
        settings = parameters.inventory(active=True)
        caps = upgrade.Caps()
        checked = staging.Checked(Z, Z, Z, Z, settings, caps, {}, ((Z, 1),), catalog, candidate,
                                  (), settings[6, "InitialTarget"][0], None)
        with patch.object(outcome.Plan, "schedule", autospec=True, side_effect=outcome.Plan.schedule) as build, \
                patch.object(staging, "scheduled_panel", wraps=staging.scheduled_panel) as quote:
            self.assertEqual(checked.preflight(parent, old_book, 1), staging.changes(model, candidate))
        self.assertEqual(checked_catalogs, [catalog])
        predecessor_builds = [] if old_plan is None else [call(old_plan, old_registry)] * 2
        self.assertEqual(build.call_args_list, [*predecessor_builds, call(plan, registry)])
        predecessor_quotes = [] if old_plan is None else [(m, old_registry, old_plan) for m in (model, candidate)]
        self.assertEqual([entry.args[:3] for entry in quote.call_args_list],
                         [*predecessor_quotes, (candidate, registry, plan)])

        charge = staging.migration_preflight(parent, candidate, (4380360862, 16983, 16983), caps,
                                             diff=(16983, 6579297280), settings=settings, catalog=catalog)
        extra = 0
        if old_plan is not None:
            quote = ScheduledPrice(capacity.layout_work(model.profile), old_plan.schedule(old_registry), effective=live)
            extra = 2 * (quote.worst[0] - quote.small)
        self.assertEqual((charge.work, charge.reserves), (290040050087936, (569255435067296 + extra, 596046416076704)))

    def test_predecessor_small_passes_and_separate_outcome_reserves(self):
        model = Model(PRODUCTION)
        blocks = PRODUCTION.configs
        candidate = Model(PRODUCTION.reconfigure((*blocks[:-1], replace(blocks[-1], width=11264))))
        size, _, fields, manifest_bytes = candidate.profile.bounds
        self.assertEqual((size, fields, manifest_bytes), (1094910848, 16982, 632854))
        stage, footprint = (4380360862, 16983, 16983), (16983, 6579297280)
        caps = upgrade.Caps()
        legacy = self.parent(model)
        historic = staging.migration_preflight(legacy, candidate, stage, caps, diff=footprint)
        self.assertEqual((historic.work, historic.reserves), (290040050087936, (569255435067296, 596046416076704)))
        settings = parameters.defaults()
        plan = outcome.Plan(1, (0,) * 32)
        live = capacity.Capacity(score=3)
        active = self.parent(model, plan=plan, settings=settings, live=live)
        caps = replace(caps, work=8 * UNIT)
        charge = staging.migration_preflight(active, candidate, stage, caps, diff=footprint)
        self.assertEqual(charge.work, historic.work)
        for index, result in enumerate((model, candidate)):
            work = capacity.layout_work(result.profile)
            price = ScheduledPrice(work, plan.schedule(roster("all")), effective=live)
            expected = historic.work + 2 * price.worst[0] + POSITION + work.service(32767)
            self.assertEqual(charge.reserves[index], expected)
        self.assertGreater(sum(charge.reserves), caps.work)
        for value in (charge.reserves[1] - 1, charge.reserves[1], charge.reserves[1] + 1):
            restricted = replace(caps, work=value)
            if value < charge.reserves[1]:
                with self.assertRaisesRegex(ValueError, "migration forward work"):
                    staging.migration_preflight(active, candidate, stage, restricted, diff=footprint)
            else:
                self.assertEqual(staging.migration_preflight(active, candidate, stage, restricted, diff=footprint),
                                 charge)
        measured = tuple(ScheduledPrice(capacity.layout_work(m.profile), schedule_for(0, 1)).actual((256,))
                         for m in (model, candidate))
        actual = staging.migration_preflight(active, candidate, stage, caps, diff=footprint, measured=measured)
        self.assertEqual(actual.work, sum(measured) + footprint[0] * POSITION)
        self.assertEqual(tuple(reserve - actual.work for reserve in actual.reserves),
                         tuple(reserve - charge.work for reserve in charge.reserves))

    def test_both_comparison_byte_ceilings_before_evaluating_migration(self):
        model = Model(PRODUCTION)
        settings = dict(parameters.defaults())
        settings[6, "ScoreUnit"] = (4 * UNIT, *settings[6, "ScoreUnit"][1:])
        plan = outcome.Plan(1, (0,) * 32)
        caps = upgrade.Caps(work=4 * UNIT)
        stage = (1, 1, 1)
        reveal_ceiling = BYTE_UNIT - 677768 - 56
        for side in (0, 1):
            for reveal in (reveal_ceiling - 1, reveal_ceiling, reveal_ceiling + 1):
                with self.subTest(side=side, reveal=reveal):
                    altered = settings | {(6, "RevealBytes"): (reveal, *settings[6, "RevealBytes"][1:])}
                    old, new = (altered, settings) if side == 0 else (settings, altered)
                    parent = self.parent(model, plan=plan, settings=old)
                    panels = (131437182843904,) * 2
                    if reveal > reveal_ceiling:
                        def measured():
                            self.fail("measured draw priced before checking forward bytes")

                        with self.assertRaisesRegex(ValueError, "migration forward representation"):
                            staging.migration_preflight(parent, model, stage, caps, settings=new, measured=measured)
                    else:
                        bill = staging.migration_preflight(parent, model, stage, caps, settings=new,
                                                           measured=lambda: panels)
                        self.assertEqual(bill.work, sum(panels))
        clean = self.parent(model, plan=plan, settings=settings)
        before = staging.migration_preflight(clean, model, stage, caps, settings=settings)
        self.assertEqual(staging.migration_preflight(clean, model, stage, caps, settings=settings), before)

    def test_stage_footprint_and_mandatory_work_limits(self):
        model = Model(PRODUCTION)
        live = capacity.Capacity(data=1, positions=1)
        parent = self.parent(model, live=live)
        caps = upgrade.Caps()
        for index, name in enumerate(("StageBytes", "StageObjects", "StageParts")):
            limit = parent.book.parameter(10, name)
            for value in (limit - 1, limit, limit + 1):
                counts = [1, 1, 1]
                counts[index] = value
                with self.subTest(field=name, value=value):
                    if value > limit:
                        with self.assertRaisesRegex(ValueError, "migration staging"):
                            staging.migration_preflight(parent, model, counts, caps, measured=(1, 1))
                    else:
                        self.assertEqual(staging.migration_preflight(parent, model, counts, caps, measured=(1, 1)).work,
                                         2)
        for key, limit in enumerate((32768, 17179869184, 300000000000000)):
            for value in (limit - 1, limit, limit + 1):
                diff, panels = [0, 0], [1, 1]
                if key < 2:
                    diff[key] = value
                else:
                    panels[1] = value - 1
                with self.subTest(limiting_field=key, value=value):
                    if value > limit:
                        error = "migration footprint" if key < 2 else "migration job work"
                        with self.assertRaisesRegex(ValueError, error):
                            staging.migration_preflight(parent, model, (1, 1, 1), caps,
                                                        diff=diff, measured=panels)
                    else:
                        charge = staging.migration_preflight(parent, model, (1, 1, 1), caps,
                                                             diff=diff, measured=panels)
                        self.assertEqual(charge.work, sum(panels) + diff[0] * POSITION)
        one = self.parent(model)
        for key, limit in enumerate((32767, 17179869160)):
            for value in (limit - 1, limit, limit + 1):
                diff = [0, 0]
                diff[key] = value
                with self.subTest(forward_field=key, value=value):
                    if value > limit:
                        with self.assertRaisesRegex(ValueError, "migration forward representation"):
                            staging.migration_preflight(one, model, (1, 1, 1), caps, diff=diff, measured=(1, 1))
                    else:
                        charge = staging.migration_preflight(one, model, (1, 1, 1), caps,
                                                             diff=diff, measured=(1, 1))
                        self.assertEqual(charge.work, 2 + diff[0] * POSITION)
