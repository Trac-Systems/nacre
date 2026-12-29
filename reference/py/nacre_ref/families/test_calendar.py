"""Worked examples, independent witnesses, and limits for dates and units."""

import os
from calendar import monthrange
from contextlib import nullcontext
from dataclasses import replace
from datetime import date, timedelta
from fractions import Fraction
from functools import cache
from itertools import permutations
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from ..guards import pinned_decoder
from ..outcome import FACTORS, MAX_SCALE, Family
from ..scorer import F, Distribution
from . import check, generate, history
from .api import (Answer, BuildCounters, Counter, HistoryResult, InputSink, InvalidCommitment,
                  InvalidRules, Job, Pass, StageCounters)
from .stream import open_streams
from .test_api import SEED, make_job, schedule_for, settings
from .test_history import ascii_decode, graphic_ids
from .test_notation import witness_ids
from .test_stream import (PrescribedStreams, assert_pick_requests, assert_protocol_work_limits,
                          draw_counts, record_picks)


_EXAMPLES = (
    ("252,1900,2,28,1,15,0,1", "1900,3,1,3,2", "1900,2,29,3,2"),
    ("252,2000,3,1,-1,-2,2,0", "2000,2,29,-2000,1", "2000,2,28,-2000,1"),
    ("252,2199,12,31,1,3,1,3", "2200,1,1,3,100000", "2200,1,1,3,1000"),
)
_NEIGHBOURS = (-1, 0, 1)


@cache
def _decoder():
    path = os.environ.get("NACRE_TOKENIZER_JSON")
    return pinned_decoder(Path(path).read_bytes()) if path else ascii_decode


def _text(values):
    return ",".join(map(str, values))


def _answer_text(state):
    end = date(*state.date) + timedelta(days=state.offset)
    powers = (0, 1, 3, 6)
    ratio = state.quantity * Fraction(10) ** (powers[state.source] - powers[state.destination])
    return _text((end.year, end.month, end.day, ratio.numerator, ratio.denominator))


def witness(job, state):
    """Spell a witness using the standard library's date and fraction arithmetic."""
    if state.context is not job.check_context:
        raise InvalidRules("generated witness state belongs to a different job")
    return witness_ids(_answer_text(state), _decoder())


def _source(job, fields=None):
    if fields is None:
        return open_streams(job)
    year, month, day, offset, quantity, first, second = fields
    remaining = list(range(4))
    remaining[0], remaining[first] = remaining[first], remaining[0]
    picks = (year - 1800, month - 1, day - 1,
             offset + 100 * (3 + job.key.level) - (offset > 0),
             quantity + 99999 - (quantity > 0), first, remaining.index(second, 1) - 1)
    return PrescribedStreams(job, {0: picks})


def _build(job, fields=None):
    source = _source(job, fields)
    prompt = []
    sink = InputSink(job, prompt.extend)
    state = generate(job, source, sink)
    sink.finish()
    return state, tuple(prompt), source


def _replay(job, ids, *, fields=None, decode=None, value=None, counters=None):
    with (nullcontext() if fields is None else
          patch.object(history, "open_streams", side_effect=lambda current: _source(current, fields))):
        return history.replay(job, ids, decode=_decoder() if decode is None else decode,
                              check_counters=StageCounters(job) if counters is None else counters,
                              claimed_value=value)


def _with_limits(level, **limits):
    job = make_job(23, level=level)
    reservations = replace(job.reservations, **limits)
    object.__setattr__(job, "reservations", reservations)
    object.__setattr__(job, "check_context", replace(job.check_context, reservations=reservations))
    return job


def _extreme(level):
    return (1800, 12, 31, -100 * (3 + level), -99999, 3, 2)


class CalendarTests(TestCase):
    def test_worked_examples(self):
        job = make_job(23)
        for prompt, answer, near_miss in _EXAMPLES:
            with self.subTest(prompt=prompt):
                fields = tuple(map(int, prompt.split(",")[1:]))
                state, ids, _ = _build(job, fields)
                self.assertEqual(ids, (154822, 154824, 154827, *graphic_ids(prompt), 154828, 154841))
                self.assertEqual(_answer_text(state), answer)
                for stop in (154820, 154827):
                    for text, value in ((answer, F), (near_miss, 0)):
                        spelled = witness_ids(text, _decoder(), stop=stop)
                        self.assertEqual(_replay(job, spelled, fields=fields, value=value),
                                         HistoryResult(value, spelled))

    def test_every_month_boundary_in_both_directions(self):
        job = make_job(23)
        for year in range(1800, 2200):
            for month in range(1, 13):
                last = monthrange(year, month)[1]
                for day, offset in ((last, 1), (1, -1)):
                    with self.subTest(year=year, month=month, day=day, offset=offset):
                        fields = (year, month, day, offset, 23, 1, 2)
                        state, _, _ = _build(job, fields)
                        self.assertEqual(_replay(job, witness(job, state), fields=fields).value, F)

    def test_all_ordered_scale_pairs_and_quantity_endpoints(self):
        job = make_job(23, level=7)
        for first, second in permutations(range(4), 2):
            for quantity in (-99999, 99999):
                with self.subTest(first=first, second=second, quantity=quantity):
                    # Walk beyond both endpoints of the input year interval.
                    fields = ((1800, 1, 1, -1000) if quantity < 0 else (2199, 12, 31, 1000))
                    fields = (*fields, quantity, first, second)
                    state, prompt, source = _build(job, fields)
                    self.assertEqual((state.source, state.destination), (first, second))
                    self.assertEqual(prompt, (154822, 154824, 154827, *graphic_ids(_text((259, *fields))),
                                              154828, 154841))
                    self.assertEqual(draw_counts(source), {0: 7})
                    self.assertEqual(_replay(job, witness(job, state), fields=fields).value, F)

    def test_largest_input_rejects_each_single_field_mutation(self):
        job = make_job(23, level=7)
        fields = (2199, 12, 31, -1000, -99999, 3, 0)
        state, prompt, _ = _build(job, fields)
        self.assertEqual(len(prompt), 36)
        expected = list(map(int, _answer_text(state).split(",")))
        self.assertEqual(expected[-2:], [-99_999_000_000, 1])
        baseline = StageCounters(job)
        self.assertEqual(_replay(job, witness(job, state), fields=fields, counters=baseline).value, F)
        for index in range(len(expected)):
            with self.subTest(index=index):
                wrong = expected.copy()
                wrong[index] += 1
                ids = witness_ids(_text(wrong), _decoder())
                counters = StageCounters(job)
                self.assertEqual(_replay(job, ids, fields=fields, counters=counters).value, 0)
                self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS],
                                 baseline.snapshot()[Counter.SCALAR_VISITS])
                self.assertEqual(counters.snapshot()[Counter.OUTPUT_IDS], len(ids))

    def test_canonical_answers_and_trailing_separator_scratch(self):
        job = make_job(23)
        fields = (1900, 2, 28, 1, 15, 0, 1)
        wrong_fields = ("1900,3,1,6,4", "1900,3,1,-3,-2", "1900,3,1,3,0")
        for text in (*wrong_fields, "1900,3,1,3,2,",
                     "+1900,3,1,3,2", "01900,3,1,3,2", "1900,3,1,-0,2", "1900,3, 1,3,2",
                     "1900,3,,3,2", "1900,3,1,3", "1900,3,1,3,2,0", "1900,3,1,3,2x",
                     "1900,3,1,9223372036854775808,2", "1900,3,1,-9223372036854775809,2"):
            with self.subTest(answer=text):
                counters = StageCounters(job)
                ids = witness_ids(text, _decoder())
                self.assertEqual(_replay(job, ids, fields=fields, counters=counters).value, 0)
                self.assertEqual(counters.snapshot()[Counter.ARITHMETIC_CELLS], 30 if text in wrong_fields else 13)
                if text.endswith(","):
                    self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS], 5)
                    self.assertEqual(counters.snapshot()[Counter.DECODED_BYTES], len(text))

    def test_turn_framing_termination_and_claims(self):
        job = make_job(23)
        state, prompt, _ = _build(job)
        answer = witness(job, state)

        def decode(tokens, budget):
            if tuple(tokens) == (94,):
                # Model a single ordinary piece containing an invalid UTF-8 byte.
                return b"\xff".decode("utf-8")
            return _decoder()(tokens, budget)

        for ids in ((154820,), answer[1:], (154842, *answer), (154842, 154820),
                    (94, *answer), (154879, *answer), (*answer[:-1], 154829)):
            with self.subTest(ids=ids):
                self.assertEqual(_replay(job, ids, decode=decode).value, 0)
        for ids in (answer[:-1], (*answer, 0)):
            with self.subTest(claim=ids), self.assertRaises(InvalidCommitment):
                _replay(job, ids)
        with self.assertRaisesRegex(InvalidCommitment, "history verdict"):
            _replay(job, answer, value=0)

        def tied_greedy(prefix):
            token = answer[len(prefix) - len(prompt)]
            return Distribution({154879: 1, token: 1}).choose(None, 0)

        self.assertEqual(history.run(job, greedy=tied_greedy, decode=_decoder(),
                                     check_counters=StageCounters(job)), HistoryResult(F, answer))

    def test_foreign_context_and_reused_or_advanced_source(self):
        job, other = make_job(23), make_job(23)
        state, _, streams = _build(job)
        answer = Answer(_answer_text(state))
        self.assertEqual(job.check_context, other.check_context)
        self.assertIsInstance(check(job, answer, state, StageCounters(job)), Pass)
        with self.assertRaisesRegex(InvalidRules, "state and counters"):
            check(other, answer, state, StageCounters(other))
        with self.assertRaisesRegex(InvalidRules, "witness state"):
            witness(other, state)
        advanced = open_streams(job)
        advanced.pick(3, 1)
        for source in (streams, advanced):
            before = source.counters.snapshot()
            sink = InputSink(job, self.fail)
            with self.assertRaisesRegex(InvalidRules, "fresh draw source"):
                generate(job, source, sink)
            self.assertEqual(source.counters.snapshot(), before)
            self.assertEqual(sink.written, 0)

    def test_seeded_draw_recipe_and_construction_bounds_in_every_band(self):
        for level, factor in enumerate(FACTORS):
            schedule = schedule_for(Family(23, enabled=True), level=level, scale=MAX_SCALE if level else 1)
            p = 3 + level
            for seed in (bytes(32), bytes([255]) * 32, SEED):
                with self.subTest(level=level, seed=seed):
                    job = Job(schedule, seed, schedule.bands[-1].first, settings=settings())
                    with record_picks() as requests:
                        state, prompt, source = _build(job)
                    year, month, day = state.date
                    assert_pick_requests(self, requests, (400, 12, monthrange(year, month)[1],
                                                          200 * p, 199998, 4, 3))
                    self.assertEqual(draw_counts(source), {0: 7})
                    self.assertTrue(1800 <= year <= 2199)
                    self.assertTrue(1 <= day <= monthrange(year, month)[1])
                    self.assertTrue(1 <= abs(state.offset) <= 100 * p)
                    self.assertTrue(1 <= abs(state.quantity) <= 99999)
                    self.assertTrue(0 <= state.source < 4 and 0 <= state.destination < 4)
                    self.assertNotEqual(state.source, state.destination)
                    self.assertEqual(job.reservations.input_ids, 512 * factor)
                    self.assertEqual(job.reservations.output_ids, 128 * factor)
                    self.assertEqual(job.reservations.decoded_bytes, 8192 * factor)
                    self.assertLessEqual(len(prompt), min(36, 128 + 4 * p * p, 512 * factor))
                    answer = witness(job, state)
                    self.assertLessEqual(len(answer), min(27, max(36, 9 * (p + 2) + 2, 8 + 21 * p),
                                                          max(30 * p + 20, 5 * p * p + 2,
                                                              7 * p * (p + 1) // 2 + 5), 128 * factor))
                    counters = StageCounters(job)
                    self.assertEqual(_replay(job, answer, counters=counters).value, F)
                    self.assertLessEqual(counters.snapshot()[Counter.DECODED_BYTES], 25)
                    self.assertEqual(counters.snapshot()[Counter.WORDS], 0)
                    self.assertEqual(counters.snapshot()[Counter.SWAP_ENTRIES], 0)


class BoundsTests(TestCase):
    def test_literal_protocol_work_limits_in_every_band(self):
        assert_protocol_work_limits(self, 23)

    def test_day_step_neighbours_in_every_band(self):
        for level in range(8):
            limit = 100 * (3 + level)
            job = make_job(23, level=level)
            for sign in (-1, 1):
                for delta in _NEIGHBOURS:
                    with self.subTest(level=level, sign=sign, delta=delta):
                        fields = (2000, 2, 29, sign * min(limit, limit + delta), 1, 0, 1)
                        state, _, _ = _build(job, fields)
                        counters = StageCounters(job)
                        if delta > 0:
                            over = replace(state, offset=sign * (limit + 1))
                            with self.assertRaisesRegex(InvalidRules, "day step bound"):
                                check(job, Answer(_answer_text(over)), over, counters)
                            self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS], 5)
                        else:
                            ids = witness(job, state)
                            self.assertEqual(_replay(job, ids, fields=fields, counters=counters).value, F)
                            # Euclid on 1, 10 takes two remainders.
                            self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS], 10 + limit + delta + 2)

    def test_cumulative_build_and_check_counter_neighbours(self):
        for level in range(8):
            job = make_job(23, level=level)
            fields = _extreme(level)
            state, _, source = _build(job, fields)
            answer = Answer(_answer_text(state))
            baseline = StageCounters(job)
            self.assertIsInstance(check(job, answer, state, baseline), Pass)
            for stage, counter in (("build", Counter.WORDS), ("build", Counter.SCALAR_VISITS),
                                   ("check", Counter.SCALAR_VISITS)):
                limit = getattr(job.reservations, counter.value)
                observed = source.counters if stage == "build" else baseline
                for delta in _NEIGHBOURS:
                    with self.subTest(level=level, stage=stage, counter=counter, delta=delta):
                        streams = _source(job, fields)
                        counters = streams.counters if stage == "build" else StageCounters(job)
                        counters.add(counter, limit - observed.snapshot()[counter] + delta)
                        emitted = []
                        sink = InputSink(job, emitted.extend)

                        def attempt():
                            if stage == "build":
                                generate(job, streams, sink)
                            else:
                                self.assertIsInstance(check(job, answer, state, counters), Pass)

                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, counter.value):
                                attempt()
                            self.assertEqual(emitted, [])
                            self.assertEqual(draw_counts(streams), {})
                        else:
                            attempt()
                            self.assertEqual(counters.snapshot()[counter], limit + delta)

    def test_scratch_neighbours_in_every_band(self):
        for level in range(8):
            job = make_job(23, level=level)
            fields = _extreme(level)
            state, _, source = _build(job, fields)
            ids = witness(job, state)
            counters = StageCounters(job)
            self.assertEqual(_replay(job, ids, fields=fields, counters=counters).value, F)
            for stage, requested, counter in (("build", source.counters, Counter.SWAP_ENTRIES),
                                              ("build", source.counters, Counter.ARITHMETIC_CELLS),
                                              ("check", counters, Counter.ARITHMETIC_CELLS)):
                peak = requested.snapshot()[counter]
                for delta in _NEIGHBOURS:
                    with self.subTest(level=level, stage=stage, counter=counter, delta=delta):
                        resized = _with_limits(level, **{counter.value: peak - delta})

                        def attempt():
                            if stage == "build":
                                _build(resized, fields)
                            else:
                                self.assertEqual(_replay(resized, ids, fields=fields).value, F)

                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, counter.value):
                                attempt()
                        else:
                            attempt()

    def test_scratch_reservation_neighbours_in_every_band(self):
        for level in range(8):
            job = make_job(23, level=level)
            for counts, counter, limit in ((BuildCounters, Counter.SWAP_ENTRIES, 256),
                                           (BuildCounters, Counter.ARITHMETIC_CELLS, 65536),
                                           (StageCounters, Counter.ARITHMETIC_CELLS, 65536)):
                for delta in _NEIGHBOURS:
                    with self.subTest(level=level, phase=counts.__name__, counter=counter, delta=delta):
                        counters = counts(job)
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, counter.value):
                                counters.observe(counter, limit + delta)
                            self.assertEqual(counters.snapshot()[counter], 0)
                        else:
                            counters.observe(counter, limit + delta)
                            self.assertEqual(counters.snapshot()[counter], limit + delta)

    def test_input_frame_and_band_cap_neighbours_in_every_band(self):
        for level, factor in enumerate(FACTORS):
            job = make_job(23, level=level)
            fields = _extreme(level)
            _, prompt, _ = _build(job, fields)
            for delta in _NEIGHBOURS:
                with self.subTest(level=level, boundary="frame", delta=delta):
                    resized = _with_limits(level, input_ids=len(prompt) + delta)
                    if delta < 0:
                        with self.assertRaisesRegex(InvalidRules, "input ID"):
                            _build(resized, fields)
                    else:
                        self.assertEqual(_build(resized, fields)[1], prompt)
                with self.subTest(level=level, boundary="band cap", delta=delta):
                    sink = InputSink(job, lambda ids: None)
                    size = 512 * factor + delta
                    if delta > 0:
                        with self.assertRaisesRegex(InvalidRules, "input ID"):
                            sink.write((0,) * size)
                        self.assertEqual(sink.written, 0)
                    else:
                        sink.write((0,) * size)
                        sink.finish()
                        self.assertEqual(sink.written, size)
        tiny = _with_limits(0, input_ids=24)
        with record_picks() as requests, self.assertRaisesRegex(InvalidRules, "input ID"):
            _build(tiny)
        self.assertEqual(requests, [])

    def test_output_id_neighbours_in_every_band(self):
        for level, factor in enumerate(FACTORS):
            job = make_job(23, level=level)
            state, prompt, _ = _build(job)
            answer = witness(job, state)
            limit = 128 * factor
            for delta in _NEIGHBOURS:
                with self.subTest(level=level, delta=delta):
                    ids = (0,) * (limit + delta - len(answer)) + answer
                    tokens = iter(ids)
                    calls = 0

                    def greedy(prefix):
                        nonlocal calls
                        self.assertEqual(len(prefix), len(prompt) + calls)
                        calls += 1
                        return next(tokens)

                    value = 0 if delta > 0 else F
                    actual = ids[:limit]
                    result = history.run(job, greedy=greedy, decode=_decoder(), check_counters=StageCounters(job))
                    self.assertEqual(result, HistoryResult(value, actual))
                    self.assertEqual(calls, len(actual))
                    self.assertEqual(_replay(job, actual, value=value), result)
                    if delta > 0:
                        with self.assertRaisesRegex(InvalidCommitment, "history length"):
                            _replay(job, ids)

    def test_decoded_byte_neighbours_in_every_band(self):
        for level, factor in enumerate(FACTORS):
            job = make_job(23, level=level)
            state, _, _ = _build(job)
            ids = witness(job, state)
            limit = 8192 * factor
            for delta in _NEIGHBOURS:
                with self.subTest(level=level, delta=delta):
                    size = limit + delta - (len(ids) - 2)

                    def decode(tokens, budget):
                        if tuple(tokens) == (0,):
                            self.assertEqual(budget, limit)
                            return "é" * (size // 2) + " " * (size % 2)
                        self.assertEqual(budget, limit - size)
                        return _decoder()(tokens, budget)

                    counters = StageCounters(job)
                    value = 0 if delta > 0 else F
                    self.assertEqual(_replay(job, (0, *ids), decode=decode, counters=counters).value, value)
                    self.assertEqual(counters.snapshot()[Counter.DECODED_BYTES], size if delta > 0 else limit + delta)

    def test_raw_work_neighbours_in_every_band(self):
        for level, factor in enumerate(FACTORS):
            schedule = schedule_for(Family(23, enabled=True), level=level, scale=2)
            required = 134_217_728 * factor
            for stage in ("build", "check"):
                for delta in _NEIGHBOURS:
                    with self.subTest(level=level, stage=stage, delta=delta):
                        available = dict(available_build_work=required, available_check_work=required)
                        available[f"available_{stage}_work"] += delta
                        arguments = (schedule, SEED, schedule.bands[-1].first)
                        if delta < 0:
                            with self.assertRaisesRegex(InvalidRules, f"available {stage} work"):
                                Job(*arguments, settings=settings(), **available)
                        else:
                            limits = Job(*arguments, settings=settings(), **available).reservations
                            self.assertEqual((limits.build_work, limits.check_work), (required, required))
