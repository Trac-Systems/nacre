"""Worked examples, exact witnesses, and limits for geometry and optimization."""

from contextlib import nullcontext
from dataclasses import replace
from fractions import Fraction
from functools import cache
from itertools import chain, combinations
import os
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from ..guards import pinned_decoder
from ..model import V
from ..outcome import FACTORS, MAX_SCALE, Family
from ..scorer import F
from . import check, generate, history
from .api import (Answer, Counter, HistoryResult, InputSink, InvalidCommitment,
                  InvalidRules, Pass, StageCounters)
from .stream import open_streams
from .test_api import make_job, schedule_for
from .test_history import ascii_decode, graphic_ids
from .test_notation import witness_ids
from .test_stream import (PrescribedStreams, assert_pick_requests, assert_protocol_work_limits,
                          draw_counts, record_picks)


_EXAMPLES = {
    7: (
        ("124,1,1,-2,1,1,2,1,1,3", "2,0,1,1,2,2,1", "1,0,1,1,2,2,1"),
        ("124,1,-1,1,-1,1,-1,3,2,1", "-6,1,2,9,2,2,1", "6,1,2,9,2,2,1"),
        ("124,2,-1,2,1,1,1,1,-1,-1", "0,9,5,9,5,1,5", "0,9,5,9,5,1,1"),
    ),
    28: (
        ("292,1,1,5,1,2,7,2,1,7,1,1", "7,3,7,3,14,3", "2,1,2,1,4,1"),
        ("292,1,1,4,2,2,8,3,3,15,2,2", "0,1,4,1,8,1", "4,1,0,1,8,1"),
        ("292,2,1,5,1,1,5,1,2,10,3,1", "5,2,0,1,15,2", "5,2,0,1,15,1"),
    ),
}
_EXTREME_POINTS = ((-99, -99), (99, -99), (-99, 99), (99, 99), (1, -2))
_EXTREME_ROWS = ((1, 20, 99), (20, 1, 99), *((1, 1, 99),) * 8)


@cache
def _decoder():
    path = os.environ.get("NACRE_TOKENIZER_JSON")
    return pinned_decoder(Path(path).read_bytes()) if path else ascii_decode


def _text(values):
    return ",".join(map(str, values))


def _answer_text(state):
    if state.context.key.family == 7:
        (x0, y0), (x1, y1), (x2, y2) = state.points[:3]
        # The signed shoelace sum gives the same doubled area as the offsets.
        area = x0 * y1 + x1 * y2 + x2 * y0 - x1 * y0 - x2 * y1 - x0 * y2
        a, b, c = state.line
        distances = (Fraction((a * x + b * y + c) ** 2, a ** 2 + b ** 2) for x, y in state.points)
        return _text(chain((area,), chain.from_iterable((d.numerator, d.denominator) for d in distances)))

    # At a fixed x the positive y coefficient forces y onto the upper
    # boundary of the feasible region, the minimum of the resource lines.
    # This boundary is piecewise linear, so its endpoints and breaks suffice.
    lines = [(Fraction(c, b), Fraction(a, b)) for a, b, c in state.rows]
    last_x = min(Fraction(c, a) for a, _, c in state.rows)
    candidates = {Fraction(0), last_x}
    for (left, slope), (right, other_slope) in combinations(lines, 2):
        if slope != other_slope:
            x = (left - right) / (slope - other_slope)
            if 0 <= x <= last_x:
                candidates.add(x)
    s, t = state.objective
    best = None
    for x in candidates:
        y = min(intercept - slope * x for intercept, slope in lines)
        candidate = (-(s * x + t * y), x, y)
        if best is None or candidate < best:
            best = candidate
    negative_score, x, y = best
    return _text(chain.from_iterable((q.numerator, q.denominator) for q in (x, y, -negative_score)))


def witness(job, state):
    """Spell a successful answer derived independently from the drawn fields."""
    if state.context is not job.check_context:
        raise InvalidRules("generated witness state belongs to a different job")
    return witness_ids(_answer_text(state), _decoder())


def _source(job, fields=None):
    if fields is None:
        return open_streams(job)
    picks = ((value + 99 - (value > 0) for value in fields) if job.key.family == 7
             else (value - 1 for value in fields))
    return PrescribedStreams(job, {0: picks})


def _build(job, fields=None):
    source = _source(job, fields)
    prompt = []
    sink = InputSink(job, prompt.extend)
    state = generate(job, source, sink)
    sink.finish()
    return state, tuple(prompt), source


def _replay(job, ids, *, fields=None, decode=None, value=None, counters=None):
    if decode is None:
        decode = _decoder()
    with (nullcontext() if fields is None else
          patch.object(history, "open_streams", side_effect=lambda current: _source(current, fields))):
        return history.replay(job, ids, decode=decode, check_counters=counters or StageCounters(job),
                              claimed_value=value)


def _with_limits(job, **limits):
    reservations = replace(job.reservations, **limits)
    object.__setattr__(job, "reservations", reservations)
    object.__setattr__(job, "check_context", replace(job.check_context, reservations=reservations))
    return job


class GeometryTests(TestCase):
    def test_worked_examples(self):
        for family, cases in _EXAMPLES.items():
            job = make_job(family)
            for prompt, answer, near_miss in cases:
                with self.subTest(family=family, prompt=prompt):
                    fields = tuple(map(int, prompt.split(",")[1:]))
                    state, ids, _ = _build(job, fields)
                    self.assertEqual(ids, (154822, 154824, 154827, *graphic_ids(prompt), 154828, 154841))
                    self.assertEqual(_answer_text(state), answer)
                    for stop in (154820, 154827):
                        good = witness_ids(answer, _decoder(), stop=stop)
                        bad = witness_ids(near_miss, _decoder(), stop=stop)
                        self.assertEqual(_replay(job, good, fields=fields), HistoryResult(F, good))
                        self.assertEqual(_replay(job, bad, fields=fields), HistoryResult(0, bad))

    def test_extreme_geometry_both_orientations_incidence_and_collinearity(self):
        job = make_job(7, level=7)
        for points, area in (
            (_EXTREME_POINTS, 39204),
            ((_EXTREME_POINTS[0], _EXTREME_POINTS[2], _EXTREME_POINTS[1], *_EXTREME_POINTS[3:]), -39204),
            (((-99, 99), (99, -99), (1, -1), *_EXTREME_POINTS[3:]), 0),
        ):
            with self.subTest(area=area):
                fields = (99, 99, 99, *chain.from_iterable((*points, *points)))
                state, _, _ = _build(job, fields)
                expected = _answer_text(state).split(",")
                self.assertEqual(expected[0], str(area))
                self.assertEqual(expected[7:11], ["39601", "2", "0", "1"])
                self.assertEqual(_replay(job, witness(job, state), fields=fields).value, F)

    def test_extreme_optimization_with_parallel_and_reordered_rows(self):
        job = make_job(28, level=7)
        for rows in (_EXTREME_ROWS, tuple(reversed(_EXTREME_ROWS))):
            with self.subTest(rows=rows):
                fields = (*chain.from_iterable(rows), 20, 20)
                state, _, _ = _build(job, fields)
                self.assertEqual(_answer_text(state), "33,7,33,7,1320,7")
                self.assertEqual(_replay(job, witness(job, state), fields=fields).value, F)

    def test_single_field_mutations(self):
        for family in _EXAMPLES:
            job = make_job(family, level=7)
            state, _, _ = _build(job)
            fields = _answer_text(state).split(",")
            good = witness(job, state)
            accepted = StageCounters(job)
            self.assertEqual(_replay(job, good, counters=accepted).value, F)
            for index, field in enumerate(fields):
                with self.subTest(family=family, index=index):
                    changed = fields.copy()
                    changed[index] = str(int(field) + 1)
                    bad = witness_ids(_text(changed), _decoder())
                    rejected = StageCounters(job)
                    self.assertEqual(_replay(job, bad, counters=rejected).value, 0)
                    self.assertEqual(rejected.snapshot()[Counter.SCALAR_VISITS],
                                     accepted.snapshot()[Counter.SCALAR_VISITS])

    def test_every_level_and_draw_count(self):
        for family in _EXAMPLES:
            for level, factor in enumerate(FACTORS):
                with self.subTest(family=family, level=level):
                    job = make_job(family, level=level)
                    p = 3 + level
                    words = 2 * p + 3 if family == 7 else 3 * p + 2
                    with record_picks() as picks:
                        state, prompt, source = _build(job)
                    populations = (198,) * words if family == 7 else (20, 20, 99) * p + (20, 20)
                    assert_pick_requests(self, picks, populations)
                    ids = witness(job, state)
                    self.assertEqual(draw_counts(source), {0: words})
                    self.assertEqual(source.counters.snapshot()[Counter.WORDS], words)
                    self.assertEqual(source.counters.snapshot()[Counter.SWAP_ENTRIES], 0)
                    self.assertIs(state.context, job.check_context)
                    self.assertFalse(hasattr(state.context.key, "seed"))
                    self.assertEqual(_decoder()(prompt[3:6], 3), str(100 + 8 * (family - 4) + level))
                    limits = job.reservations
                    self.assertEqual((limits.input_ids, limits.output_ids, limits.decoded_bytes,
                                      limits.build_work, limits.check_work, limits.turns),
                                     (512 * factor, 128 * factor, 8192 * factor,
                                      134217728 * factor, 134217728 * factor, 1))
                    self.assertLessEqual(len(prompt), min(limits.input_ids, 128 + 4 * p * p))
                    bound = (max(6 * (2 * p + 1) + 2, 20 * p + 2, 48, 16 * p + 9) if family == 7
                             else max(44, 20 * p + 18))
                    common = max(30 * p + 20, 5 * p * p + 2, 7 * p * (p + 1) // 2 + 5)
                    self.assertLessEqual(len(ids), min(limits.output_ids, bound, common))
                    counters = StageCounters(job)
                    self.assertEqual(_replay(job, ids, counters=counters, value=F), HistoryResult(F, ids))
                    build = source.counters.snapshot()
                    checked = counters.snapshot()
                    self.assertEqual(checked[Counter.WORDS], 0)
                    self.assertEqual(checked[Counter.SWAP_ENTRIES], 0)
                    self.assertEqual(checked[Counter.TURNS], 1)
                    self.assertEqual(checked[Counter.DECODED_BYTES], len(ids) - 2)
                    self.assertEqual(checked[Counter.INPUT_IDS], len(prompt))
                    self.assertEqual(build[Counter.ARITHMETIC_CELLS], 0)
                    self.assertEqual(build[Counter.SCALAR_VISITS], words)
                    if family == 7:
                        self.assertLessEqual(checked[Counter.ARITHMETIC_CELLS], 71)
                        self.assertLessEqual(checked[Counter.SCALAR_VISITS], 259 * p + 1)
                    else:
                        self.assertLessEqual(checked[Counter.ARITHMETIC_CELLS], 87)
                        pairs = (p + 2) * (p + 1) // 2
                        self.assertLessEqual(checked[Counter.SCALAR_VISITS], pairs * (p + 1) + p + 779)

    def test_malformed_answers_and_history_claims(self):
        for family, cases in _EXAMPLES.items():
            job = make_job(family)
            prompt, answer, _ = cases[0]
            fields = tuple(map(int, prompt.split(",")[1:]))
            good = witness_ids(answer, _decoder())
            _, rest = answer.split(",", 1)
            for malformed in (f"+{answer}", f"0{answer}", f"-0,{rest}", f"{answer},",
                              f"{answer} ", answer.rsplit(",", 1)[0], f"{2**63},{rest}",
                              f"{-2**63 - 1},{rest}", f"{answer},0"):
                with self.subTest(family=family, malformed=malformed):
                    ids = witness_ids(malformed, _decoder())
                    self.assertEqual(_replay(job, ids, fields=fields).value, 0)
            for bad in ((154820,), good[1:], (154842, *good), (*good[:-1], 154829),
                        (V - 1, *good), (127, *good), (*good[:-1], 154842, 154820)):
                with self.subTest(family=family, ids=bad):
                    self.assertEqual(_replay(job, bad, fields=fields), HistoryResult(0, bad))
            for bad, value in ((good[:-1], None), ((*good, 0), None), (good, 0)):
                with self.subTest(family=family, claimed=bad, value=value):
                    with self.assertRaises(InvalidCommitment):
                        _replay(job, bad, fields=fields, value=value)

    def test_nonreduced_rationals(self):
        for family, cases in _EXAMPLES.items():
            job = make_job(family)
            prompt, answer, _ = cases[0]
            fields = tuple(map(int, prompt.split(",")[1:]))
            values = list(map(int, answer.split(",")))
            for index in range(int(family == 7), len(values), 2):
                for scale in (2, -1):
                    with self.subTest(family=family, index=index, scale=scale):
                        changed = values.copy()
                        changed[index] *= scale
                        changed[index + 1] *= scale
                        self.assertEqual(_replay(job, witness_ids(_text(changed), _decoder()), fields=fields).value, 0)


class BoundsTests(TestCase):
    def test_literal_protocol_work_limits_in_every_band(self):
        assert_protocol_work_limits(self, 7, 28)

    def test_maximum_loop_dimensions(self):
        for family in _EXAMPLES:
            for level in (6, 7):
                with self.subTest(family=family, level=level):
                    job = make_job(family, level=level)
                    p = 3 + level
                    if family == 7:
                        fields = (99, 99, 99, *((99, 99) * p))
                        # The remainder sequence is 9801, 0 for each point.
                        visits = 5 * p + 1
                    else:
                        fields = (*chain.from_iterable((1 + 2 * i, 20 - 2 * i, 21) for i in range(p)),
                                  20, 20)
                        # Every pair supplies a nonnegative vertex. The
                        # unique optimum has raw values (42, 42, 1680) / 42.
                        visits = (p + 2) * (p + 1) // 2 * (p + 1) + p + 14
                    state, _, _ = _build(job, fields)
                    counters = StageCounters(job)
                    self.assertEqual(_replay(job, witness(job, state), fields=fields, counters=counters).value, F)
                    self.assertEqual(counters.snapshot()[Counter.SCALAR_VISITS], visits)
            with self.subTest(family=family, level=8):
                with self.assertRaisesRegex(ValueError, "plan levels"):
                    schedule_for(Family(family, 1, 0, enabled=True), level=8, scale=MAX_SCALE)

    def test_word_and_visit_counter_edges(self):
        for family in _EXAMPLES:
            job = make_job(family, level=7)
            state, _, original = _build(job)
            expected = _answer_text(state)
            baseline = StageCounters(job)
            self.assertIsInstance(check(job, Answer(expected), state, baseline), Pass)
            for counter in (Counter.WORDS, Counter.SCALAR_VISITS):
                limit = getattr(job.reservations, counter.value)
                size = original.counters.snapshot()[counter]
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, phase="build", counter=counter, delta=delta):
                        source = _source(job)
                        source.counters.add(counter, limit - size + delta)
                        sink = InputSink(job, lambda ids: None)
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, counter.value):
                                generate(job, source, sink)
                            self.assertEqual(sink.written, 0)
                        else:
                            generate(job, source, sink)
                            self.assertEqual(source.counters.snapshot()[counter], limit + delta)
            counter = Counter.SCALAR_VISITS
            limit = job.reservations.scalar_visits
            size = baseline.snapshot()[counter]
            for delta in (-1, 0, 1):
                with self.subTest(family=family, phase="check", delta=delta):
                    counters = StageCounters(job)
                    counters.add(counter, limit - size + delta)
                    if delta > 0:
                        with self.assertRaisesRegex(InvalidRules, counter.value):
                            check(job, Answer(expected), state, counters)
                        self.assertEqual(counters.snapshot()[counter], limit)
                    else:
                        self.assertIsInstance(check(job, Answer(expected), state, counters), Pass)
                        self.assertEqual(counters.snapshot()[counter], limit + delta)

    def test_scratch_edges(self):
        for family in _EXAMPLES:
            job = make_job(family, level=7)
            state, prompt, source = _build(job)
            counters = StageCounters(job)
            ids = witness(job, state)
            self.assertEqual(_replay(job, ids, counters=counters).value, F)
            build_cells = source.counters.snapshot()[Counter.ARITHMETIC_CELLS]
            check_cells = counters.snapshot()[Counter.ARITHMETIC_CELLS]
            for delta in (-1, 0, 1):
                with self.subTest(family=family, phase="build", delta=delta):
                    resized = _with_limits(make_job(family, level=7), arithmetic_cells=build_cells - delta)
                    if delta > 0:
                        with self.assertRaisesRegex(InvalidRules, "arithmetic_cells"):
                            _build(resized)
                    else:
                        self.assertEqual(_build(resized)[1], prompt)
                with self.subTest(family=family, phase="check", delta=delta):
                    resized = _with_limits(make_job(family, level=7), arithmetic_cells=check_cells - delta)
                    if delta > 0:
                        with self.assertRaisesRegex(InvalidRules, "arithmetic_cells"):
                            _replay(resized, ids)
                    else:
                        self.assertEqual(_replay(resized, ids).value, F)

    def test_input_edges_at_every_band(self):
        for family in _EXAMPLES:
            for level, factor in enumerate(FACTORS):
                job = make_job(family, level=level)
                _, prompt, _ = _build(job)
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, boundary="frame", delta=delta):
                        resized = _with_limits(make_job(family, level=level), input_ids=len(prompt) + delta)
                        if delta < 0:
                            with self.assertRaisesRegex(InvalidRules, "input ID"):
                                _build(resized)
                        else:
                            self.assertEqual(_build(resized)[1], prompt)
                    with self.subTest(family=family, level=level, boundary="band cap", delta=delta):
                        sink = InputSink(job, lambda tokens: None)
                        size = 512 * factor + delta
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "input ID"):
                                sink.write((0,) * size)
                            self.assertEqual(sink.written, 0)
                        else:
                            sink.write((0,) * size)
                            sink.finish()
                            self.assertEqual(sink.written, size)

    def test_output_id_edges_for_real_witnesses(self):
        for family in _EXAMPLES:
            for level in range(8):
                job = make_job(family, level=level)
                state, prompt, _ = _build(job)
                answer = witness(job, state)
                limit = job.reservations.output_ids
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        ids = (0,) * (limit + delta - len(answer)) + answer
                        script = iter(ids)
                        calls = 0

                        def greedy(prefix):
                            nonlocal calls
                            self.assertEqual(len(prefix), len(prompt) + calls)
                            calls += 1
                            return next(script)

                        value = 0 if delta > 0 else F
                        actual = ids[:limit]
                        result = history.run(job, greedy=greedy, decode=_decoder(),
                                             check_counters=StageCounters(job))
                        self.assertEqual(result, HistoryResult(value, actual))
                        self.assertEqual(calls, len(actual))
                        self.assertEqual(_replay(job, actual, value=value), result)

    def test_decoded_byte_edges_include_thinking(self):
        for family in _EXAMPLES:
            for level in range(8):
                job = make_job(family, level=level)
                state, _, _ = _build(job)
                answer = witness(job, state)
                limit = job.reservations.decoded_bytes
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        # One ordinary token expands to a synthetic thinking
                        # span. The answer keeps its ordinary exact spelling.
                        thinking = limit + delta - (len(answer) - 2)

                        def decode(tokens, budget):
                            if tuple(tokens) == (0,):
                                self.assertEqual(budget, limit)
                                return "é" * (thinking // 2) + " " * (thinking % 2)
                            self.assertEqual(budget, limit - thinking)
                            return _decoder()(tokens, budget)

                        ids = (0, *answer)
                        counters = StageCounters(job)
                        self.assertEqual(_replay(job, ids, counters=counters, decode=decode).value,
                                         0 if delta > 0 else F)
                        self.assertEqual(counters.snapshot()[Counter.DECODED_BYTES],
                                         thinking if delta > 0 else limit + delta)
