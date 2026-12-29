"""Interface, dispatch and bounds tests for the generated exam shells."""

import sys
from dataclasses import replace
from functools import cache
from importlib import import_module
from unittest import TestCase
from unittest.mock import Mock, patch

from ..consensus import Pending
from ..model import T, V
from ..outcome import BASE_ROWS, FACTORS, MAX_SCALE, Band, Family, FamilyNotImplemented, Plan, Registry
from ..parameters import inventory
from . import GENERATOR_1, check, generate
from .api import (Answer, BoundedStreams, BuildCounters, Counter, Fail, FamilyState, InputSink, InvalidCommitment,
                  InvalidRules, InvalidTurn, Job, Pass, Reply, StageCounters)
from .stream import open_streams


FAMILY_IDS = {
    "vectors": (0, 30),
    "postfix": (1,),
    "calls": (2,),
    "retrieval": (3,),
    "algebra": (4, 5),
    "moments": (6, 31),
    "geometry": (7, 28),
    "proofs": (8, 9),
    "optima": (10, 11),
    "relations": (12, 13),
    "quantities": (14, 15),
    "symbols": (16, 17),
    "strings": (18, 22),
    "balances": (19, 20),
    "intervals": (21, 24),
    "calendar": (23,),
    "discrete": (25, 29),
    "arrays": (26, 27),
}
HELPERS = ("stream", "math", "notation", "history", "typed")
SEED = bytes(range(32))


@cache
def settings(active=True):
    return inventory(active=active)


def schedule_for(family: Family, *, level=0, scale=1):
    families = list(Registry.launch().families)
    if family.id < len(families):
        families[family.id] = family
    else:
        families.append(family)
    registry = Registry(tuple(families))
    plan = Plan(scale, tuple(level if item.id == family.id else 0 for item in families))
    return plan.schedule(registry)


def make_job(family_id=0, *, generator=1, level=0):
    family = Family(family_id, generator, int(family_id == 3), enabled=True)
    schedule = schedule_for(family, level=level, scale=MAX_SCALE if level else 1)
    return Job(schedule, SEED, schedule.bands[-1].first, settings=settings())


def assert_refusal(test, job, function, *args, **kwargs):
    with test.assertRaises(FamilyNotImplemented) as error:
        function(job, *args, **kwargs)
    test.assertEqual((error.exception.id, error.exception.generator), (job.key.family, job.key.generator))


def assert_family_shell(test, module, witness):
    for family_id in FAMILY_IDS[module.__name__.rsplit(".", 1)[-1]]:
        with test.subTest(family=family_id):
            job = make_job(family_id)
            counters = BuildCounters(job)
            streams = Mock(spec=BoundedStreams)
            streams.counters = counters
            emit = Mock()
            sink = InputSink(job, emit)
            state = FamilyState()
            assert_refusal(test, job, module.generate, streams, sink, counters)
            check_counts = StageCounters(job)
            assert_refusal(test, job, module.check, Answer(""), state, check_counts)
            assert_refusal(test, job, generate, streams, sink)
            assert_refusal(test, job, check, Answer(""), state, check_counts)
            assert_refusal(test, job, witness, state)
            test.assertEqual(counters.snapshot(), dict.fromkeys(Counter, 0))
            test.assertEqual(streams.mock_calls, [])
            emit.assert_not_called()


class InterfaceTests(TestCase):
    def test_check_refuses_another_jobs_state_with_fresh_counters(self):
        from .history import _turn
        from .test_history import ascii_decode

        for name in ("vectors", "postfix", "calls", "retrieval", "algebra", "moments", "geometry"):
            witness = import_module(f"{__package__}.test_{name}").witness
            for family in FAMILY_IDS[name]:
                with self.subTest(family=family):
                    job, other = make_job(family), make_job(family)
                    self.assertEqual(job.check_context, other.check_context)
                    state = generate(job, open_streams(job), InputSink(job, lambda ids: None))
                    output = witness(job, state)
                    if family == 2:
                        output = output[:output.index(154829) + 1]
                    turn = _turn(job, output, ascii_decode, StageCounters(job))
                    result = check(job, turn, state, StageCounters(job))
                    self.assertIsInstance(result, Reply if family == 2 else Pass)
                    with self.assertRaises(InvalidRules):
                        check(other, turn, state, StageCounters(other))

    def test_scoring_import_excludes_test_modules(self):
        # A fresh process tests the scoring import independently of unittest's imports.
        from subprocess import run

        run([sys.executable, "-B", "-c",
             f"import sys; import {__package__}; "
             f"assert not any(n.startswith('{__package__}.test_') or "
             f"n == '{__package__}.cross' for n in sys.modules)"], check=True)

    def test_dispatch_covers_each_id_and_calls_its_module(self):
        expected = [family_id for ids in FAMILY_IDS.values() for family_id in ids]
        self.assertEqual(sorted(expected), list(range(32)))
        self.assertEqual(sorted(GENERATOR_1), list(range(32)))
        for name, ids in FAMILY_IDS.items():
            module = import_module(f".{name}", __package__)
            for family_id in ids:
                with self.subTest(family=family_id):
                    self.assertIs(GENERATOR_1[family_id], module)
                    job = make_job(family_id)
                    streams = Mock(spec=BoundedStreams)
                    build_counts, check_counts = BuildCounters(job), StageCounters(job)
                    streams.counters = build_counts
                    emit = Mock()
                    sink = InputSink(job, emit)
                    state = FamilyState()
                    turn = Answer("")
                    verdict = Pass()

                    def build(job, streams, sink, counters):
                        sink.write((0,))
                        return state

                    with patch.object(module, "generate", side_effect=build) as builder:
                        self.assertIs(generate(job, streams, sink), state)
                        builder.assert_called_once_with(job, streams, sink, build_counts)
                        emit.assert_called_once_with((0,))
                    with patch.object(module, "check", return_value=verdict) as checker:
                        self.assertIs(check(job, turn, state, check_counts), verdict)
                        checker.assert_called_once_with(job.check_context, turn, state, check_counts)

    def test_unsupported_version_and_id_keep_the_groundwork_refusal(self):
        for job in (make_job(3, generator=2), make_job(32)):
            with self.subTest(key=job.key):
                counts = StageCounters(job)
                streams = Mock(spec=BoundedStreams)
                emit = Mock()
                sink = InputSink(job, emit)
                with patch.object(GENERATOR_1[3], "generate") as builder:
                    assert_refusal(self, job, generate, streams, sink)
                    builder.assert_not_called()
                with patch.object(GENERATOR_1[3], "check") as checker:
                    assert_refusal(self, job, check, Answer(""), FamilyState(), counts)
                    checker.assert_not_called()
                emit.assert_not_called()

    def test_dispatch_requires_resources_from_the_same_checked_job(self):
        job, other_job = make_job(5), make_job(3)
        emit = Mock()
        streams, sink = open_streams(job), InputSink(job, emit)
        family = GENERATOR_1[job.key.family]
        with patch.object(family, "generate") as builder, patch.object(family, "check") as checker:
            with self.assertRaises(InvalidRules):
                generate(job, open_streams(other_job), sink)
            with self.assertRaises(InvalidRules):
                generate(job, streams, InputSink(other_job, emit))
            for counts in (StageCounters(other_job), streams.counters):
                with self.assertRaises(InvalidRules):
                    check(job, Answer(""), FamilyState(), counts)
            builder.assert_not_called()
            checker.assert_not_called()
        emit.assert_not_called()

    def test_build_refuses_a_reused_or_advanced_draw_source(self):
        for family in (0, 1, 2, 3, 4, 5, 6, 7, 28, 30, 31):
            with self.subTest(family=family):
                job = make_job(family)
                streams = open_streams(job)
                generate(job, streams, InputSink(job, lambda ids: None))
                counts = streams.counters.snapshot()
                emit = Mock()
                with self.assertRaises(InvalidRules):
                    generate(job, streams, InputSink(job, emit))
                self.assertEqual(streams.counters.snapshot(), counts)
                emit.assert_not_called()

        job = make_job()
        streams = open_streams(job)
        streams.pick(255, 1)
        with self.assertRaises(InvalidRules):
            generate(job, streams, InputSink(job, lambda ids: None))
        self.assertEqual(streams.counters.snapshot()[Counter.WORDS], 1)

    def test_job_binds_first_and_last_positions_of_both_bands(self):
        for family in (Family(0, enabled=True), Family(3, class_=1, enabled=True)):
            for level, factor in enumerate(FACTORS):
                with self.subTest(family=family.id, level=level):
                    schedule = schedule_for(family, level=level, scale=MAX_SCALE)
                    self.assertEqual(len(schedule.bands), 1 if level == 0 else 2)
                    for band in schedule.bands:
                        width = 8192 if family.class_ else 512
                        quota = (64 if family.class_ else 16) * MAX_SCALE // len(schedule.bands)
                        for position, ordinal in ((band.first, 0), (band.first + quota - 1, quota - 1)):
                            expected = schedule.job(SEED, position)
                            job = Job(schedule, SEED, position, settings=settings(), claimed_key=expected)
                            self.assertEqual(job.key, expected)
                            self.assertEqual(job.key.ordinal, ordinal)
                            self.assertEqual(job.key.level, band.level)
                            self.assertEqual((job.position, job.class_), (position, family.class_))
                            f = factor if band.level else 1
                            self.assertEqual(job.factor, f)
                            limits = job.reservations
                            self.assertEqual(
                                (limits.input_ids, limits.output_ids, limits.decoded_bytes), (width*f, 128*f, 8192*f),
                            )
                            self.assertLessEqual(limits.input_ids + limits.output_ids, T)
                            self.assertEqual((limits.build_work, limits.check_work), (134217728*f,) * 2)

    def test_bad_job_and_claims_have_distinct_errors(self):
        family = Family(3, class_=1, enabled=True)
        schedule = schedule_for(family)
        for position in (BASE_ROWS - 1, schedule.rows, False):
            with self.assertRaises(InvalidRules):
                Job(schedule, SEED, position, settings=settings())
        with self.assertRaises(InvalidRules):
            Job(schedule_for(replace(family, enabled=False), scale=0), SEED, BASE_ROWS, settings=settings())
        with self.assertRaises(InvalidRules):
            Job(schedule_for(replace(family, class_=0)), SEED, BASE_ROWS, settings=settings())
        with self.assertRaises(InvalidRules):
            Job(schedule, SEED, BASE_ROWS, kind=24, settings=settings())
        with self.assertRaises(InvalidRules):
            Job(schedule, SEED, BASE_ROWS, settings=settings(False))
        with self.assertRaises(InvalidRules):
            Job(schedule, SEED[:-1], BASE_ROWS, settings=settings())
        with self.assertRaises(Pending):
            Job(schedule, None, BASE_ROWS, settings=settings())

        key = schedule.job(SEED, BASE_ROWS)
        for claim in (replace(key, seed=bytes(32)), replace(key, family=0), replace(key, level=1),
                      replace(key, ordinal=1), replace(key, generator=2)):
            with self.assertRaises(InvalidCommitment):
                Job(schedule, SEED, BASE_ROWS, settings=settings(), claimed_key=claim)
        fail, success, reply = Fail(), Pass(), Reply((0,), FamilyState())
        self.assertNotEqual(fail, success)
        self.assertNotEqual(fail, reply)
        self.assertFalse(isinstance(fail, (Pending, InvalidCommitment, InvalidRules, InvalidTurn)))

    def test_job_context_reservation_at_limit_edges(self):
        schedule = schedule_for(Family(3, class_=1, enabled=True))
        for total in (1_048_575, 1_048_576, 1_048_577):
            with self.subTest(total=total):
                # Current bands fit T. Vary only the synthetic input reservation.
                with patch.object(Band, "input_ids", property(lambda band: total - band.output_ids)):
                    if total > T:
                        with self.assertRaisesRegex(InvalidRules, "context"):
                            Job(schedule, SEED, BASE_ROWS, settings=settings())
                    else:
                        limits = Job(schedule, SEED, BASE_ROWS, settings=settings()).reservations
                        self.assertEqual(limits.input_ids + limits.output_ids, total)

    def test_job_preflights_available_raw_work_in_each_band(self):
        fixed_settings = settings()
        for family in (Family(2, enabled=True), Family(3, class_=1, enabled=True)):
            for level, factor in enumerate(FACTORS):
                schedule = schedule_for(family, level=level, scale=2)
                required = 134_217_728 * factor
                for build_delta in (-1, 0, 1):
                    for check_delta in (-1, 0, 1):
                        with self.subTest(family=family.id, level=level,
                                          build=build_delta, check=check_delta):
                            def preflight():
                                return Job(schedule, SEED, schedule.bands[-1].first, settings=fixed_settings,
                                           available_build_work=required + build_delta,
                                           available_check_work=required + check_delta)

                            if build_delta < 0 or check_delta < 0:
                                stage = "build" if build_delta < 0 else "check"
                                with self.assertRaisesRegex(InvalidRules, f"available {stage} work"):
                                    preflight()
                            else:
                                limits = preflight().reservations
                                self.assertEqual((limits.build_work, limits.check_work), (required, required))

    def test_producer_coordinates_are_commitments_under_valid_policy(self):
        schedule = schedule_for(Family(3, class_=1, enabled=True))
        key = schedule.job(SEED, BASE_ROWS)
        for kind, position in ((24, BASE_ROWS), (25, BASE_ROWS - 1), (25, schedule.rows),
                               (25, BASE_ROWS + 1), (25, False), (25, 2**64)):
            with self.subTest(kind=kind, position=position):
                with self.assertRaises(InvalidCommitment):
                    Job(schedule, SEED, position, settings=settings(), kind=kind, claimed_key=key)
        with self.assertRaises(InvalidCommitment):
            Job(schedule, SEED, BASE_ROWS, settings=settings(), claimed_key=replace(key, ordinal=1))
        with self.assertRaises(InvalidRules):
            Job(schedule, SEED, BASE_ROWS, settings=settings(False), kind=24, claimed_key=key)

    def test_stage_counters_at_and_above_every_common_limit(self):
        job = make_job(31, level=7)
        build, check_counts = BuildCounters(job), StageCounters(job)
        for counter in Counter:
            with self.subTest(counter=counter):
                limit = getattr(job.reservations, counter.value)
                if counter in (Counter.SWAP_ENTRIES, Counter.ARITHMETIC_CELLS):
                    build.observe(counter, limit)
                    build.observe(counter, 0)
                    with self.assertRaises(InvalidRules):
                        build.observe(counter, limit + 1)
                else:
                    build.add(counter, limit - 1)
                    build.add(counter)
                    with self.assertRaises(InvalidRules):
                        build.add(counter)
                self.assertEqual(build.snapshot()[counter], limit)
                self.assertEqual(check_counts.snapshot()[counter], 0)
        early = BuildCounters(make_job(3, level=7))
        early.add(Counter.WORDS, 2**17)
        early.observe(Counter.SWAP_ENTRIES, 2**17)
        with self.assertRaises(InvalidRules):
            early.add(Counter.WORDS)
        with self.assertRaises(InvalidRules):
            early.observe(Counter.SWAP_ENTRIES, 2**17 + 1)

    def test_input_sink_checks_total_and_token_range_before_emitting(self):
        for family_id in (0, 3):
            with self.subTest(family=family_id):
                job = make_job(family_id, level=7)
                limit = job.reservations.input_ids
                emit = Mock()
                sink = InputSink(job, emit)
                with self.assertRaises(InvalidRules):
                    sink.finish()
                with self.assertRaises(InvalidRules):
                    sink.write((V,))
                emit.assert_not_called()
                sink.write(bytes(limit - 1))
                if family_id == 3:
                    with self.assertRaises(InvalidRules):
                        sink.finish()
                else:
                    sink.finish()
                sink.write((0,))
                sink.finish()
                with self.assertRaises(InvalidRules):
                    sink.write((0,))
                self.assertEqual((sink.written, emit.call_count), (limit, 2))

    def test_history_turn_counter_covers_call_paths_and_single_turns(self):
        for family, level, limit in ((0, 0, 1), (2, 0, 3), (2, 7, 10), (3, 7, 1), (31, 7, 1)):
            with self.subTest(family=family, level=level):
                job = make_job(family, level=level)
                build, check_counts = BuildCounters(job), StageCounters(job)
                self.assertEqual(job.reservations.turns, limit)
                for count in range(1, limit + 1):
                    check_counts.add(Counter.TURNS)
                    self.assertEqual(check_counts.snapshot()[Counter.TURNS], count)
                with self.assertRaises(InvalidRules):
                    check_counts.add(Counter.TURNS)
                self.assertEqual(check_counts.snapshot()[Counter.TURNS], limit)
                self.assertEqual(build.snapshot()[Counter.TURNS], 0)


def load_tests(loader, tests, _pattern):
    modules = (*HELPERS, *FAMILY_IDS, "integration")
    tests.addTests(loader.loadTestsFromNames(f"{__package__}.test_{name}" for name in modules))
    return tests
