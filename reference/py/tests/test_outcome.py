"""Shadow vectors and the payment-off replay regression."""
from dataclasses import replace
from unittest import TestCase

from reference.py.nacre_ref.catalog import QUOTAS
from reference.py.nacre_ref.consensus import Pending
from reference.py.nacre_ref.model import BlockCfg, Model, PRODUCTION
from reference.py.nacre_ref.nbe import H, V1, seq, u8, u16, u32, u64
from reference.py.nacre_ref.outcome import (
    BASE_ROWS, CheckedHeight, Difficulty, ExamBridge, Family, FamilyNotImplemented, GenerationKey,
    Observation, OutcomeDraw, Plan, Price, Registry, check, decode_policy1_pool,
    generate, policy1_pool, score_outcomes,
)
from reference.py.nacre_ref.parameters import SPEC
from reference.py.nacre_ref.scorer import Work


def enabled(ids=range(32)):
    ids = set(ids)
    return Registry(tuple(replace(f, enabled=f.id in ids) for f in Registry.launch().families))


def price(exponent, profile=PRODUCTION):
    work = Work(Model(profile))
    return Price(work, sum(work.panel().values()), work.service(32767), exponent=exponent)


def large_layout():
    sparse, linear = (64, 256, 256, 1536, 512, 32, 128), (64, 128)
    slots = tuple((i, True) for i in range(288))
    layers = tuple(BlockCfg(12288 if i < 3 else 2048, () if i < 3 else slots, h=4096,
                            attention=sparse if i % 4 == 3 else linear) for i in range(45))
    return replace(PRODUCTION, h=4096, n=45, blocks=layers + (layers[3],))


def base_draw():
    rows = []
    for kind, quota in enumerate(QUOTAS):
        for i in range(quota):
            family = u64(len(rows)) + bytes([1]) * 24
            problem = family[:-1] + bytes([2])
            rows.append(u8(kind) + u32(i) + family + problem + u32(0))
    return V1 + bytes([2]) * 32 + bytes([3]) * 32 + seq(rows)


class OutcomeRules(TestCase):
    def test_exact_codecs_and_bindings(self):
        registry = enabled()
        assert Registry.launch().families == tuple(Family(i, 1, int(i == 3)) for i in range(32))
        with self.assertRaises(ValueError):
            Registry.launch().extension()
        raw = registry.extension()
        assert len(raw) == 403 and registry.decode_extension(raw) == registry
        assert raw[2:18] == b"".join(map(u16, (1, 2, 4, 8, 16, 32, 64, 126)))
        for bad in [raw[:i] for i in range(len(raw))] + [raw + b"\0"]:
            with self.assertRaises(ValueError):
                registry.decode_extension(bad)
        for offset, value in ((0, 3), (2, 2), (18, 33), (19, 32), (31, 0), (30, 2)):
            with self.assertRaises(ValueError):
                registry.decode_extension(raw[:offset] + u8(value) + raw[offset + 1:])

        pool = (SPEC.parent / "crates/nacre-rules/tests/fixtures/pool.nbe").read_bytes()
        new_pool = policy1_pool(pool, registry)
        assert len(new_pool) == len(pool) + 403
        assert decode_policy1_pool(new_pool, pool, registry) == registry
        with self.assertRaises(ValueError):
            decode_policy1_pool(new_pool + b"\0", pool, registry)

        plan = Plan(8192, (7,) * 32)
        raw = plan.encode(registry)
        assert len(raw) == 39 and Plan.decode(raw, registry) == plan
        for bad in [raw[:i] for i in range(len(raw))] + [raw + b"\0"]:
            with self.assertRaises(ValueError):
                Plan.decode(bad, registry)
        for offset in range(7, 39):
            for level in range(8, 256):
                with self.assertRaises(ValueError):
                    Plan.decode(raw[:offset] + u8(level) + raw[offset + 1:], registry)
        for scale in (1, 3, 16384):
            with self.assertRaises(ValueError):
                Plan(scale, (7,) * 32).encode(registry)
        with self.assertRaises(ValueError):
            Plan(16384, (0,) * 32).encode(registry)

        base = base_draw()
        recipe = OutcomeDraw(base, plan)
        draw = recipe.encode(registry)
        decoded = OutcomeDraw.decode(draw, registry)
        assert len(draw) == 112819 and decoded == recipe
        decoded.verify(base, plan)
        for length in range(len(draw)):
            with self.assertRaises(ValueError):
                OutcomeDraw.decode(draw[:length], registry)
        with self.assertRaises(ValueError):
            OutcomeDraw.decode(draw + b"\0", registry)
        with self.assertRaises(ValueError):
            decoded.verify(base, Plan.initial(registry))
        altered = base[:34] + b"\0" + base[35:]
        assert OutcomeDraw(altered, plan).id(registry) != recipe.id(registry)
        with self.assertRaises(ValueError):
            decoded.verify(base[:2] + b"\0" + base[3:], plan)
        first = 66 + len(raw) + 2
        second = first + 73
        duplicate = draw[:second + 5] + draw[first + 5:first + 37] + draw[second + 37:]
        with self.assertRaises(ValueError):
            OutcomeDraw.decode(duplicate, registry)
        with self.assertRaises(ValueError):
            OutcomeDraw.decode(draw[:second + 37] + draw[first + 37:first + 69] + draw[second + 69:], registry)
        with self.assertRaises(ValueError):
            OutcomeDraw.decode(draw[:second + 1] + u32(0) + draw[second + 5:], registry)
        bridge = ExamBridge(bytes([1]) * 32, H("exam-pool", new_pool), bytes([2]) * 32)
        assert len(bridge.encode()) == 100 and ExamBridge.decode(bridge.encode()) == bridge
        with self.assertRaises(ValueError):
            ExamBridge.decode(bridge.encode()[:-1] + b"\2")

    def test_draw_decode_checks_absolute_start_bounds(self):
        registry = enabled()
        draw = OutcomeDraw(base_draw(), Plan.initial(registry)).encode(registry)
        first_start = 66 + Plan.wire_bytes(registry) + 2 + 69
        for kind, maximum in ((0, 2097152 - 160), (6, 2097152 - 2048), (7, 0)):
            start = first_start + sum(QUOTAS[:kind]) * 73
            OutcomeDraw.decode(draw[:start] + u32(maximum) + draw[start + 4:], registry)
            for invalid in (maximum + 1, 2**32 - 1):
                with self.subTest(kind=kind, start=invalid), self.assertRaises(ValueError):
                    OutcomeDraw.decode(draw[:start] + u32(invalid) + draw[start + 4:], registry)

    def test_draw_bound_leaves_room_for_the_smallest_pool_prefix(self):
        families = enabled([0]).families + tuple(Family(i) for i in range(32, 87354))
        registry = Registry(families)
        draw = OutcomeDraw(base_draw(), Plan.initial(registry))
        assert len(draw.encode(registry)) == 200143
        assert OutcomeDraw.possible_wire_length(200143)
        assert not OutcomeDraw.possible_wire_length(200144)
        with self.assertRaises(ValueError):
            Registry(families + (Family(87354),))

    def test_first_enablement_requires_initial_roster(self):
        launch = Registry.launch()
        active = enabled((0, 3))
        launch.check_successor(active, rules_upgrade=True)
        families = active.families
        for label, rows in (
                ("extra ID", families + (Family(32),)),
                ("new generator", families[:3] + (replace(families[3], generator=2),) + families[4:]),
                ("new class", families[:3] + (replace(families[3], generator=2, class_=0),) + families[4:])):
            with self.subTest(change=label):
                successor = Registry(rows)
                active.check_successor(successor, rules_upgrade=True)
                with self.assertRaises(ValueError):
                    launch.check_successor(successor, rules_upgrade=True)

    def test_weights_roster_and_indexed_jobs(self):
        registry = enabled()
        off = enabled(i for i in range(32) if i != 3)
        for r, m in ((registry, 32), (off, 31), (enabled([0]), 1)):
            assert all(r.weight(f.id).as_integer_ratio() == (1, 16 * m) for f in r.enabled)
            assert sum(r.weight(f.id) for f in r.families).as_integer_ratio() == (1, 16)
        assert not off.weight(3)
        with self.assertRaises(ValueError):
            registry.weight(32)
        plan = Plan(8, (2,) * 32)
        with self.assertRaises(ValueError):
            plan.successor(registry, off, rules_upgrade=False)
        assert plan.successor(registry, registry, rules_upgrade=False) == plan
        suspended = plan.successor(registry, off, rules_upgrade=True)
        assert suspended == Plan(0, plan.levels)
        assert suspended.successor(off, registry, rules_upgrade=True).levels[3] == 2

        families = list(off.families)
        families[2] = replace(families[2], class_=1)
        with self.assertRaises(ValueError):
            off.check_successor(Registry(tuple(families)), rules_upgrade=True)
        families[2] = replace(families[2], generator=2)
        families += [Family(i) for i in range(32, 129)]
        expanded = Registry(tuple(families))
        assert expanded.extension()[18:20] == b"\x81\x01"
        assert suspended.successor(off, expanded, rules_upgrade=True).levels == (2,) * 32 + (0,) * 97
        with self.assertRaises(ValueError):
            expanded.check_successor(off, rules_upgrade=True)
        downgraded = Registry(tuple(families[:2] + [replace(families[2], generator=1)] + families[3:]))
        with self.assertRaises(ValueError):
            expanded.check_successor(downgraded, rules_upgrade=True)
        with self.assertRaises(ValueError):
            Registry(tuple(families[:-1] + [families[-2]]))

        schedule = Plan(8192, (7,) * 32).schedule(registry)
        assert schedule.rows == 4589064 and len(schedule.bands) == 64
        assert schedule.score_bytes() == 41303438
        band = schedule.bands[7]
        assert (band.family.id, band.level, band.quota) == (3, 7, 262144)
        assert (band.input_ids, band.output_ids, band.decoded_bytes) == (1032192, 16128, 1032192)
        key = schedule.job(bytes(32), band.first + 42)
        assert key == GenerationKey(1, bytes(32), 3, 7, 42)
        preimage = b"\x01\x00" + bytes(32) + u64(3) + u8(7) + u32(42) + u8(5) + u32(7)
        expected = H("exam-generate", preimage)
        assert key.word(5, 7) == expected
        for changed in (replace(key, generator=2), replace(key, seed=bytes([1]) * 32),
                        replace(key, family=2), replace(key, level=6), replace(key, ordinal=41)):
            assert changed.word(5, 7) != expected
        assert key.word(6, 7) != expected and key.word(5, 8) != expected and key.pick(5, 7, 1) == 0
        selection = int.from_bytes(expected[4:8], "little")
        assert selection and key.pick(5, 7, 2**32) == selection
        with self.assertRaises(ValueError):
            key.pick(5, 7, 0)
        for bad in (BASE_ROWS - 1, schedule.rows):
            with self.assertRaises(ValueError):
                schedule.job(bytes(32), bad)
        for family in registry.families:
            subject = replace(key, family=family.id, generator=family.generator)
            for call, args in ((generate, (subject,)), (check, (subject, ()))):
                with self.assertRaises(FamilyNotImplemented) as error:
                    call(*args)
                assert (error.exception.id, error.exception.generator) == (family.id, family.generator)

    def test_endpoint_rounding_paired_se_and_veto(self):
        registry = enabled()
        for scale, level, family, w, l, gain, se, minimum in (
                (1, 0, 0, 1, 0, 524288, 524288, 4198599), (1, 0, 0, 12, 0, 6291456, 937875, 7507295),
                (1, 0, 0, 13, 0, 6815744, 845389, 6767407), (4, 0, 0, 32, 0, 4194304, 528433, 4231759),
                (4, 0, 0, 33, 0, 4325376, 528175, 4229695), (1, 0, 3, 32, 0, 4194304, 528433, 4231759),
                (1, 0, 3, 33, 0, 4325376, 528175, 4229695), (128, 5, 0, 51, 8, 352256, 43830, 354935),
                (128, 5, 0, 51, 7, 360448, 43412, 351591)):
            levels = tuple(level if i == family else 0 for i in range(32))
            schedule = Plan(scale, levels).schedule(registry)
            results = [(w, l, 0) if b.family.id == family else (0, 0, 0) for b in schedule.bands]
            (before, after), error, veto = score_outcomes(schedule, (0, 0), 0, results)
            assert (after - before, error, 8 * error + 4295, veto) == (gain, se, minimum, True)
        schedule = Plan(1, (0,) * 32).schedule(registry)
        results = [(8 if b.family.id == 3 else 2, 0, 0) for b in schedule.bands]
        (before, after), error, _ = score_outcomes(schedule, (0, 0), 0, results)
        assert (after - before, error, 8 * error + 4295) == (33554432, 4003553, 32032719)

        for r in (registry, enabled(i for i in range(32) if i != 3), enabled([0])):
            schedule = Plan(1, (0,) * 32).schedule(r)
            counts = [(b.quota // 4, 0, 0) for b in schedule.bands]
            assert score_outcomes(schedule, (0, 0), 0, counts)[0] == (0, 1 << 26)
        for level, gain, required in ((0, 3145728, 2887223), (1, 1572864, 2050911)):
            schedule = Plan(8, (level,) + (0,) * 31).schedule(registry)
            counts = [(48 if level == 0 else 24, 0, 0)] + [(0, 0, 0)] * (len(schedule.bands) - 1)
            (before, after), error, _ = score_outcomes(schedule, (0, 0), 0, counts)
            assert (after - before, 8 * error + 4295) == (gain, required)
        schedule = Plan(8, (2,) * 32).schedule(registry)
        counts = [(0, 1, 0)] + [(0, 0, 0)] * (len(schedule.bands) - 1)
        assert score_outcomes(schedule, (0, 0), 0, counts)[2]
        counts[:2] = [(0, 2, 0), (3, 0, 0)]
        assert not score_outcomes(schedule, (0, 0), 0, counts)[2]
        empty = Plan.initial(registry).schedule(registry)
        assert empty.score_bytes() == 15756
        first = score_outcomes(empty, (-3072000, -1024000), 0, ())[0]
        second = score_outcomes(empty, (-1024000, 3072000), 0, ())[0]
        assert first == (-2, 0) and second == (0, 2)
        assert sum(x[1] - x[0] for x in (first, second)) == 4

    def test_standard_error_must_fit_u64_after_rounding_up(self):
        registry = enabled([0])
        schedule = Plan.initial(registry).schedule(registry)
        limit = (2**64 - 1)**2
        assert score_outcomes(schedule, (0, 0), limit, ())[1] == 2**64 - 1
        with self.assertRaises(ValueError):
            score_outcomes(schedule, (0, 0), limit + 1, ())

    def test_paired_counts_and_prior_variance_enter_the_same_endpoints(self):
        registry = enabled([0])
        schedule = Plan(1, (0,) * 32).schedule(registry)
        unit = 1 << 24
        assert score_outcomes(schedule, (0, 0), 2 * unit + 1, ((1, 0, 3),)) == (
            (3 * unit, 4 * unit), unit + 1, True)
        with self.assertRaises(ValueError):
            score_outcomes(schedule, (0, 0), 0, ((1, 0, 16),))
        registry = enabled([0, 1, 2])
        schedule = Plan(1, (0,) * 32).schedule(registry)
        counts = ((0, 0, 1), (0, 0, 0), (0, 0, 0))
        assert score_outcomes(schedule, (512000, 512000), 0, counts)[0] == (5592406, 5592406)

    def test_first_activation_starts_every_family_at_level_zero(self):
        launch, active = Registry.launch(), enabled([0])
        inactive = Plan(0, (7,) * 32)
        assert inactive.successor(launch, active, rules_upgrade=True) == Plan.initial(active)

    def test_direct_generation_key_rejects_level_eight(self):
        key = GenerationKey(1, bytes(32), 0, 8, 0)
        with self.assertRaises(ValueError):
            key.word(0, 0)
        with self.assertRaises(ValueError):
            key.pick(0, 0, 100)
        assert 0 <= replace(key, level=7).pick(0, 0, 100) < 100

    def test_delivery_window_is_applied_once_per_branch(self):
        launch, active = Registry.launch(), enabled()
        prepared = Difficulty(Plan.initial(launch), 1)
        initial = prepared.successor(launch, active, rules_upgrade=True, height=10081)
        capacity = price(10)
        updated = initial.update(active, 10104, (), capacity)
        assert updated.plan.scale == 1
        history = tuple(CheckedHeight(height) for height in range(10081, 10369))
        with self.assertRaises(ValueError):
            updated.update(active, 10392, history, capacity)
        second = updated.update(active, 10248, (), capacity)
        assert second.update(active, 10392, history, capacity).plan.scale == 4
        smaller = enabled([0])
        with self.assertRaises(ValueError):
            updated.successor(active, smaller, rules_upgrade=True, height=10249)
        between = updated.successor(active, smaller, rules_upgrade=True, height=10220)
        with self.assertRaises(ValueError):
            between.update(smaller, 10392, (), capacity)
        assert between.update(smaller, 10248, (), capacity).plan.scale == 1
        on_due = updated.successor(active, smaller, rules_upgrade=True, height=10248)
        with self.assertRaises(ValueError):
            on_due.update(smaller, 10248, (), capacity)
        assert on_due.update(smaller, 10392, (), capacity).plan.scale == 1
        for height in (10104, 9960):
            with self.subTest(height=height), self.assertRaises(ValueError):
                updated.update(active, height, (), capacity)
        assert initial.update(active, 10104, (), capacity) == updated
        same_rules = updated.successor(active, active, rules_upgrade=False, height=10104)
        with self.assertRaises(ValueError):
            same_rules.update(active, 10104, (), capacity)
        switched = prepared.successor(launch, active, rules_upgrade=True, height=10104)
        with self.assertRaises(ValueError):
            switched.update(active, 10104, (), capacity)

    def test_difficulty_windows_and_capacity_cuts(self):
        registry = enabled()
        initial = Difficulty(Plan.initial(registry), 1)
        idle = lambda first: tuple(CheckedHeight(i) for i in range(first, first + 288))
        active = initial.update(registry, 168, (), price(1))
        assert active.plan.scale == 0
        active = active.update(registry, 312, idle(1), price(2))
        assert active.plan.scale == 0
        active = active.update(registry, 456, idle(145), price(3))
        assert active.plan.scale == 1
        active = active.update(registry, 600, idle(289), price(3))
        assert active.plan.scale == 1

        def observations(height, successes, first, second):
            return tuple(CheckedHeight(height + i, tuple(
                Observation(j, 0, (True,) * n + (False,) * (16 - n))
                for j, n in enumerate(successes) if i % 144 >= 144 - (first if i < 144 else second)[j]))
                for i in range(288))

        history = observations(433, [11, 12, 12], [96, 96, 96], [96, 95, 96])
        with self.assertRaises(ValueError):
            active.update(registry, 743, history, price(5))
        for rows in (history[1:], history[:1] + history[:-1]):
            with self.assertRaises(Pending):
                active.update(registry, 744, rows, price(5))
        stepped = active.update(registry, 744, history, price(5))
        assert stepped.plan.scale == 2 and stepped.plan.levels[:4] == (0, 0, 1, 0)
        assert active.plan.levels[2] == 0
        first_qualifying = next(row.height for row in history[:144]
                                if any(entry.id == 2 for entry in row.regular_baseline))
        assert 474 <= first_qualifying <= 576
        missing_first = observations(433, [11, 12, 12], [96, 96, 95], [96, 95, 96])
        assert active.update(registry, 744, missing_first, price(5)).plan.levels[2] == 0
        assert active.update(registry, 744, history, price(3)).plan == active.plan
        old_starts = observations(577, [12, 12, 12], [144] * 3, [144] * 3)
        cut = stepped.update(registry, 888, old_starts, price(0))
        assert cut.plan == Plan(0, stepped.plan.levels)
        rolled = old_starts[144:] + idle(865)[:144]
        resumed = cut.update(registry, 1032, rolled, price(5))
        assert resumed.plan.scale == 2 and resumed.plan.levels[2] == 1
        off = enabled(i for i in range(32) if i != 3)
        changed = stepped.successor(registry, off, rules_upgrade=True, height=744)
        assert changed.update(off, 888, (), price(5)).plan.levels == changed.plan.levels

    def test_cyclic_step_and_exact_score_reserve(self):
        registry = enabled([0, 1, 3])
        initial = Difficulty(Plan(1, (0,) * 32), 1)
        work = Work(Model(PRODUCTION))
        base = sum(work.panel().values())
        service = work.service(32767)
        standard = Price(work, base, service, exponent=5)
        schedule = Plan(2, (1,) + (0,) * 31).schedule(registry)
        reserve = 4 * standard.panel(schedule)[0] + 1073741824 + service
        unit = (reserve + 31) // 32
        exact = service + 32 * unit - reserve
        limits = Price(work, base, exact, score_unit=unit, exponent=5)
        too_small = Price(work, base, exact + 1, score_unit=unit, exponent=5)

        def history(first):
            baseline = tuple(Observation(i, 0, (True,) * 16) for i in (0, 1, 3))
            return tuple(CheckedHeight(height, baseline) for height in range(first, first + 288))

        def idle(first):
            return tuple(CheckedHeight(height) for height in range(first, first + 288))

        hold = Price(work, base, 0, reveal_bytes=0, score_unit=2**128 - 1, exponent=1)
        initial = initial.update(registry, 168, (), hold)
        for height, first in ((312, 1), (456, 145), (600, 289)):
            initial = initial.update(registry, height, idle(first), hold)
        assert initial.plan.scale == 1
        assert initial.update(registry, 744, history(433), limits).plan == Plan(2, (1,) + (0,) * 31)
        rotated = initial.update(registry, 744, idle(433), hold).update(registry, 888, idle(577), hold)
        assert rotated.update(registry, 1032, history(721), limits).plan == Plan(2, (0, 1) + (0,) * 30)
        assert initial.update(registry, 744, history(433), too_small).plan.levels == initial.plan.levels

    def test_observations_are_unique_and_levels_saturate_at_seven(self):
        registry = enabled([0])
        initial = Difficulty(Plan(2, (7,) * 32), 1)
        terms = price(10)
        observation = Observation(0, 7, (True,) * 16)
        history = tuple(CheckedHeight(height, (observation,)) for height in range(1, 289))
        initial = initial.update(registry, 168, (), terms)
        assert initial.update(registry, 312, history, terms).plan.levels[0] == 7
        duplicate = replace(history[0], regular_baseline=(observation, observation))
        with self.assertRaises(ValueError):
            initial.update(registry, 312, (duplicate,) + history[1:], terms)

    def test_comparison_bytes_limit_scale_and_slots(self):
        registry = enabled([0])
        initial = Difficulty(Plan.initial(registry), 1)
        work = Work(Model(PRODUCTION))
        base = sum(work.panel().values())
        reveal = 1048576 - (80248 + 56) - 16 * (43 + 1024)
        exact = Price(work, base, 0, reveal_bytes=reveal, score_unit=2**100, exponent=1)
        short = Price(work, base, 0, reveal_bytes=reveal + 1, score_unit=2**100, exponent=1)
        assert initial.update(registry, 168, (), exact).plan.scale == 1
        assert initial.update(registry, 168, (), short).plan.scale == 0
        assert exact.slots((1, 1048577)) == 1

    def test_packing_and_delivery(self):
        registry = enabled()
        large = large_layout()
        for layout, r, exponent, level, rows, work, size, slots in (
                (PRODUCTION, 0, 0, 0, 1544, 131437182843904, 145840, 1),
                (PRODUCTION, 1, 3, 0, 2104, 1282446778629120, 743360, 3),
                (PRODUCTION, 2, 4, 0, 2664, 2433456374414336, 1340880, 3),
                (PRODUCTION, 2, 5, 1, 2664, 3610961153686528, 1914320, 5),
                (PRODUCTION, 4, 7, 2, 3784, 11919893527919616, 5976560, 6),
                (PRODUCTION, 8, 10, 3, 6024, 43019998952946688, 20982320, 16),
                (PRODUCTION, 32, 15, 5, 19464, 661903366334970880, 303692720, 34),
                (PRODUCTION, 8192, 34, 7, 4589064, 773921170243569843200, 298496309680, 15981),
                (large, 1, 9, 0, 2104, 107503534384910080, 743360, 2),
                (large, 2, 11, 1, 2664, 294376662773796608, 1914320, 4)):
            terms = price(exponent, layout)
            schedule = Plan(r, (level,) * 32).schedule(registry)
            panel = terms.panel(schedule)
            assert (schedule.rows, *panel, terms.slots(panel)) == (rows, work, size, slots)
            prior_scale = 0 if r == 2 and level else r // 2
            previous = Difficulty(Plan(prior_scale, (level,) * 32), 1)
            assert previous.update(registry, 168, (), terms).plan.scale == r
            if exponent:
                assert previous.update(registry, 168, (), price(exponent - 1, layout)).plan.scale < r
        terms = price(5)
        schedule = Plan(2, (1, 1, 1, 0) + (1,) * 28).schedule(registry)
        panel = terms.panel(schedule)
        assert (*panel, terms.slots(panel)) == (3375497683467264, 1848784, 5)
        off = enabled(i for i in range(32) if i != 3)
        schedule = Plan(2, (1,) * 32).schedule(off)
        assert (schedule.rows, *terms.panel(schedule), schedule.retrieval_positions()) == (2536, 2912993241005056, 1712208, 0)
        schedule = Plan(4, (2,) * 32).schedule(registry)
        assert schedule.retrieval_positions() == 5242880
        large_budget = Price(Work(Model(PRODUCTION)), 1, 0, score_unit=1, exponent=2**40)
        assert large_budget.slots((2**128 - 1, 2**128 - 1)) == 2**64 - 1
        for positions, exp, observed, equivalent in ((404352, 7, 26104540, 87522),
                                                     (5647232, 7, 364579364, 1222348),
                                                     (404352, 5, 104418161, 350089)):
            points = 7 * positions * 197897824 * 2**32 // (720000000000000 << exp)
            assert points == observed
            assert (144 * points * 100000 + 2**31) // 2**32 == equivalent
