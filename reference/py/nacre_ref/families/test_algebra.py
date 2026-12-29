"""Worked cases, constructive witnesses and bounds for families 4 and 5."""

from dataclasses import replace
from fractions import Fraction
from itertools import chain
from math import prod
from unittest import TestCase
from unittest.mock import patch

from ..model import V
from ..outcome import FACTORS, FamilyNotImplemented
from ..scorer import F, Distribution
from . import algebra, check, generate, history
from .api import (Answer, Call, Counter, Fail, FamilyState, HistoryResult, Ids, InputSink,
                  InvalidCommitment, InvalidRules, Job, Pass, StageCounters)
from .stream import open_streams
from .test_api import assert_refusal, make_job
from .test_history import ascii_decode, graphic_ids, options
from .test_notation import witness_ids
from .test_stream import (PrescribedStreams, assert_pick_requests, assert_protocol_work_limits,
                          draw_counts, record_picks)


_WORKED = {
    4: (
        ("100,0,2,1,2,-1,3,2,-1,1,-1", "6,5,1,4,2,0,0", "6,-115,275,-221,87,-15,1"),
        ("100,1,1,1,1,1,1,1,-1,1,-1", "1,0,1,0,-1,0,-1", "1,0,1,0,-1,0,1"),
        ("100,2,3,2,-1,2,-1,1,1,1,1", "-5,12,-7,-2,0,0,0", "-5,12,-7,-2,0,0"),
    ),
    5: (
        ("108,-1,1,3,-2,1,0,0,1,1,2,0,5", "1,1,2,1,-1,1", "1,1,2,1,1,1"),
        ("108,1,3,0,2,-1,2,2,-1,2,0,0,1", "1,2,1,2,-3,4", "1,2,1,2,-6,8"),
        ("108,3,0,0,-2,1,-2,3,1,3,1,0,-2", "-2,3,0,1,5,9", "-2,3,0,1,5,3"),
    ),
}


def _population_offsets(size, values):
    population = list(range(size))
    for step, value in enumerate(values):
        other = population.index(value, step)
        yield other - step
        population[step], population[other] = population[other], population[step]


def _signed_offset(value, bound):
    return value + bound - int(value > 0)


def _pivot(row):
    return max(column for column, value in enumerate(row[:-1]) if value)


def _polynomial_picks(operation, shift, a, b, points):
    return {
        0: (operation, shift - 1, *(_signed_offset(value, 9) for value in (*a, *b))),
        1: tuple(_population_offsets(32, points)),
    }


def _linear_picks(rows):
    rows = tuple(rows)
    order = tuple(map(_pivot, rows))
    ordered = sorted(rows, key=_pivot)
    triangle = (value - 1 if column == pivot else _signed_offset(value, 3)
                for pivot, row in enumerate(ordered)
                for column, value in enumerate(row[:pivot + 1]))
    right_sides = (_signed_offset(row[-1], 9) for row in ordered)
    return {0: (*triangle, *right_sides, *_population_offsets(len(rows), order))}


def _worked_picks(family, prompt):
    _, *fields = map(int, prompt.split(","))
    if family == 4:
        return _polynomial_picks(*fields[:2], fields[2:6], fields[6:], range(7))
    return _linear_picks(tuple(fields[start:start + 4]) for start in range(0, 12, 4))


def _build(job, source):
    prompt = []
    sink = InputSink(job, prompt.extend)
    state = generate(job, source, sink)
    sink.finish()
    return tuple(prompt), state


def _polynomial_witness(state):
    p = len(state.a) - 1
    coefficients = [0] * (2*p + 1)
    if state.operation == 1:
        for i, a in enumerate(state.a):
            for j, b in enumerate(state.b):
                coefficients[i + j] += a * b
    else:
        for i, (a, b) in enumerate(zip(state.a, state.b)):
            if state.operation == 0:
                coefficients[i] += state.shift * (a + b)
                coefficients[i + 1] += a + b
            else:
                coefficients[i] += (i - 1) * a
                if i:
                    coefficients[i - 1] += i * state.shift * a
    return coefficients


def _linear_witness(rows):
    coordinates = []
    for pivot, row in enumerate(sorted(rows, key=_pivot)):
        residual = row[-1] - sum(a * x for a, x in zip(row, coordinates))
        coordinates.append(Fraction(residual, row[pivot]))
    return list(chain.from_iterable((value.numerator, value.denominator) for value in coordinates))


def witness(job: Job, state: FamilyState, *, decode=ascii_decode, stop=154820) -> Ids:
    """Construct an empty-thinking witness from the build's transient state."""
    if job.key.generator == 1:
        if job.key.family == 4 and isinstance(state, algebra._Polynomial):
            return witness_ids(_text(_polynomial_witness(state)), decode, stop=stop)
        if job.key.family == 5 and isinstance(state, algebra._LinearSystem):
            return witness_ids(_text(_linear_witness(state.rows)), decode, stop=stop)
    raise FamilyNotImplemented(job.key)


def _text(values):
    return ",".join(map(str, values))


def _extreme_polynomial(operation):
    a = (9 if operation == 1 else -9,) * 11
    b = (-9 if operation == 0 else 9,) * 11
    points = (*range(31, 15, -1), *range(5))
    return _polynomial_picks(operation, 9, a, b, points)


def _extreme_rows(diagonal=3, lower=-1, right=-1):
    return tuple(tuple([lower] * pivot + [diagonal] + [0] * (9 - pivot) + [right])
                 for pivot in reversed(range(10)))


class AlgebraTests(TestCase):
    def test_literal_protocol_work_limits_in_every_band(self):
        assert_protocol_work_limits(self, 4, 5)

    def assert_replay(self, job, ids, value, *, picks=None, decode=ascii_decode):
        opts = options(job, decode=decode)
        if picks is None:
            result = history.replay(job, ids, claimed_value=value, **opts)
        else:
            with patch.object(history, "open_streams", return_value=PrescribedStreams(job, picks)):
                result = history.replay(job, ids, claimed_value=value, **opts)
        self.assertEqual(result, HistoryResult(value, ids))
        self.assertEqual(opts["check_counters"].snapshot()[Counter.WORDS], 0)
        return opts

    def test_worked_examples(self):
        for family, examples in _WORKED.items():
            for case, (prompt, passing, failing) in enumerate(examples):
                with self.subTest(family=family, case=case):
                    job = make_job(family)
                    picks = _worked_picks(family, prompt)
                    ids, state = _build(job, PrescribedStreams(job, picks))
                    self.assertEqual(ids, (154822, 154824, 154827, *graphic_ids(prompt),
                                           154828, 154841))
                    good = witness_ids(passing, ascii_decode)
                    self.assertEqual(witness(job, state), good)
                    accepted = self.assert_replay(job, good, F, picks=picks)
                    rejected = self.assert_replay(job, witness_ids(failing, ascii_decode), 0,
                                                  picks=picks)
                    if family == 4 and case == 0:
                        # The near miss agrees at the first six points.
                        self.assertEqual(rejected["check_counters"].snapshot()[Counter.SCALAR_VISITS],
                                         accepted["check_counters"].snapshot()[Counter.SCALAR_VISITS])

    def test_extreme_polynomials_and_every_coefficient_mutation(self):
        for operation, bound in enumerate((180, 81*11, 90*10 + 9)):
            with self.subTest(operation=operation):
                job = make_job(4, level=7)
                picks = _extreme_polynomial(operation)
                source = PrescribedStreams(job, picks)
                _, state = _build(job, source)
                self.assertEqual(state.points, (*range(31, 15, -1), *range(5)))
                self.assertEqual(source.counters.snapshot()[Counter.SWAP_ENTRIES], 32)
                correct = _polynomial_witness(state)
                self.assertEqual(len(correct), 21)
                self.assertLessEqual(max(map(abs, correct)), bound)
                self.assert_replay(job, witness(job, state), F, picks=picks)
                for index in range(len(correct)):
                    with self.subTest(index=index):
                        mutated = correct.copy()
                        mutated[index] += 1
                        self.assert_replay(job, witness_ids(_text(mutated), ascii_decode), 0,
                                           picks=picks)
                for coefficient in (-1025, -1024, 1024, 1025):
                    with self.subTest(coefficient=coefficient):
                        mutated = [coefficient] * len(correct)
                        opts = self.assert_replay(job, witness_ids(_text(mutated), ascii_decode), 0,
                                                  picks=picks)
                        visits = opts["check_counters"].snapshot()[Counter.SCALAR_VISITS]
                        self.assertEqual(visits > len(correct), abs(coefficient) <= 1024)
                        if visits > len(correct):
                            value = sum(c * 31**i for i, c in enumerate(mutated))
                            self.assertLess(abs(value), 2**115)

    def test_extreme_linear_systems_and_every_rational_field_mutation(self):
        job = make_job(5, level=7)
        for rows in (_extreme_rows(), _extreme_rows(diagonal=1, lower=-3, right=9)):
            with self.subTest(diagonal=rows[0][9]):
                picks = _linear_picks(rows)
                _, state = _build(job, PrescribedStreams(job, picks))
                self.assertEqual(state.rows, rows)
                self.assertEqual(sum(len(row) - 1 for row in rows), 100)
                common = prod(row[_pivot(row)] for row in rows)
                correct = _linear_witness(rows)
                coordinates = [Fraction(n, d) for n, d in zip(correct[::2], correct[1::2])]
                self.assertEqual(coordinates[-1].denominator, common)
                self.assertEqual(common, rows[0][9]**10)
                self.assertTrue(all(common % x.denominator == 0 for x in coordinates))
                self.assertLessEqual(max(map(abs, coordinates)), 9*4**9)
                if common == 1:
                    self.assertEqual(coordinates[-1], 9*4**9)
                accepted = self.assert_replay(job, witness(job, state, stop=154827), F, picks=picks)
                for index in range(len(correct)):
                    with self.subTest(index=index):
                        mutated = correct.copy()
                        mutated[index] += 1
                        rejected = self.assert_replay(job, witness_ids(_text(mutated), ascii_decode),
                                                      0, picks=picks)
                        if index == len(correct) - 1:
                            self.assertEqual(
                                rejected["check_counters"].snapshot()[Counter.SCALAR_VISITS],
                                accepted["check_counters"].snapshot()[Counter.SCALAR_VISITS],
                            )

    def test_draw_counts_and_construction_bounds_in_each_band(self):
        for family in (4, 5):
            for level, factor in enumerate(FACTORS):
                with self.subTest(family=family, level=level):
                    job = make_job(family, level=level)
                    p = 3 + level
                    source = open_streams(job)
                    with record_picks() as picks:
                        prompt, state = _build(job, source)
                    if family == 4:
                        assert_pick_requests(self, picks, (3, 9) + (18,) * (2 * (p + 1)),
                                             range(32, 32 - (2 * p + 1), -1))
                    else:
                        matrix = tuple(n for row in range(p) for n in ((6,) * row + (3,)))
                        assert_pick_requests(self, picks, matrix + (18,) * p + tuple(range(p, 0, -1)))
                    expected = {0: 2*p + 4, 1: 2*p + 1} if family == 4 else {0: p*(p + 1)//2 + 2*p}
                    self.assertEqual(draw_counts(source), expected)
                    self.assertEqual(source.counters.snapshot()[Counter.WORDS], sum(expected.values()))
                    self.assertEqual(prompt[3:6], graphic_ids(str(100 + 8*(family - 4) + level)))
                    fields = ascii_decode(prompt[3:-2], len(prompt)).split(",")
                    self.assertEqual(len(fields) - 1, 2*p + 4 if family == 4 else p*(p + 1))
                    if family == 4:
                        self.assertEqual(len(set(state.points)), 2*p + 1)
                        self.assertTrue(all(0 <= point < 32 for point in state.points))
                    good = witness(job, state)
                    self.assertLessEqual(len(prompt), 128 + 4*p*p)
                    self.assertLessEqual(len(good), max(6*(2*p + 1) + 2, 20*p + 2, 48, 16*p + 9))
                    self.assertLessEqual(len(good), max(30*p + 20, 5*p*p + 2, 7*p*(p + 1)//2 + 5))
                    limits = job.reservations
                    self.assertEqual((limits.input_ids, limits.output_ids, limits.decoded_bytes,
                                      limits.build_work, limits.check_work),
                                     (512*factor, 128*factor, 8192*factor,
                                      134217728*factor, 134217728*factor))
                    self.assertLessEqual(len(prompt), limits.input_ids)
                    self.assertLessEqual(len(good), limits.output_ids)
                    self.assertLessEqual(len(good) - 2, limits.decoded_bytes)

                    opts = self.assert_replay(job, good, F)
                    counters = opts["check_counters"].snapshot()
                    self.assertEqual(counters[Counter.INPUT_IDS], len(prompt))
                    self.assertEqual(counters[Counter.OUTPUT_IDS], len(good))
                    self.assertEqual(counters[Counter.DECODED_BYTES], len(good) - 2)
                    self.assertEqual(counters[Counter.TURNS], 1)

    def test_input_output_and_decoder_edges_in_each_band(self):
        for family in (4, 5):
            for level in range(8):
                job = make_job(family, level=level)
                limits = job.reservations
                prompt, state = _build(job, open_streams(job))
                good = witness(job, state)
                for delta in (-1, 0, 1):
                    with self.subTest(family=family, level=level, delta=delta):
                        sink = InputSink(job, lambda ids: None)
                        sink.write(prompt)
                        padding = (0,) * (limits.input_ids + delta - len(prompt))
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidRules, "input ID bound"):
                                sink.write(padding)
                            self.assertEqual(sink.written, len(prompt))
                        else:
                            sink.write(padding)
                            sink.finish()
                            self.assertEqual(sink.written, limits.input_ids + delta)

                        output = (0,) * (limits.output_ids + delta - len(good)) + good
                        if delta > 0:
                            with self.assertRaisesRegex(InvalidCommitment, "history length"):
                                history.replay(job, output, **options(job))
                        stream = iter(output)
                        self.assertEqual(
                            history.run(job, greedy=lambda prefix: next(stream), **options(job)),
                            HistoryResult(0 if delta > 0 else F, output[:limits.output_ids]),
                        )

                        for bounded in (True, False):
                            # Expand thinking independently of output IDs. The answer uses real
                            # graphic pieces, and the decoder must enforce the budget left for it.
                            def expand(ids, budget):
                                if tuple(ids) != (94,):
                                    self.assertEqual(budget, len(good) - 2 - delta)
                                    return ascii_decode(ids, budget if bounded else len(ids))
                                self.assertEqual(budget, limits.decoded_bytes)
                                size = budget - len(good[1:-1]) + delta
                                return "é" * (size // 2) + " " * (size % 2)

                            decoded = self.assert_replay(job, (94, *good), 0 if delta > 0 else F,
                                                         decode=expand)
                            expected = limits.decoded_bytes - len(good[1:-1]) + delta
                            if delta <= 0:
                                expected += len(good[1:-1])
                            self.assertEqual(decoded["check_counters"].snapshot()[Counter.DECODED_BYTES],
                                             expected)

    def test_build_and_check_resource_edges(self):
        for family, picks in ((4, _extreme_polynomial(2)), (5, _linear_picks(_extreme_rows()))):
            job = make_job(family, level=7)
            source = PrescribedStreams(job, picks)
            _, state = _build(job, source)
            answer = Answer(ascii_decode(witness(job, state)[1:-1], job.reservations.decoded_bytes))
            counters = StageCounters(job)
            self.assertEqual(check(job, answer, state, counters), Pass())
            for build, measured in ((True, source.counters.snapshot()), (False, counters.snapshot())):
                for counter, used in measured.items():
                    if not used:
                        continue
                    for delta in (-1, 0, 1):
                        with self.subTest(family=family, build=build, counter=counter, delta=delta):
                            edge_job = make_job(family, level=7)
                            limit = getattr(edge_job.reservations, counter.value)
                            # Prefill cumulative counters to exercise the actual limit. For a
                            # peak counter, set the budget around the peak observed above.
                            peak = counter in (Counter.SWAP_ENTRIES, Counter.ARITHMETIC_CELLS)
                            if peak:
                                narrowed = replace(edge_job.reservations, **{counter.value: used - delta})
                                # Narrow only the stage under test, keeping the bound job context.
                                owner = edge_job if build else edge_job.check_context
                                object.__setattr__(owner, "reservations", narrowed)
                            edge_source = PrescribedStreams(edge_job, picks)
                            stage = edge_source.counters if build else StageCounters(edge_job)
                            if not peak:
                                stage.add(counter, limit - used + delta)

                            def run():
                                if build:
                                    _build(edge_job, edge_source)
                                else:
                                    _, edge_state = _build(edge_job, edge_source)
                                    self.assertEqual(check(edge_job, answer, edge_state, stage), Pass())

                            if delta > 0:
                                with self.assertRaisesRegex(InvalidRules, f"{counter.value} bound"):
                                    run()
                            else:
                                run()
                                self.assertEqual(stage.snapshot()[counter], used if peak else limit + delta)

    def test_ordinary_turn_contract_through_history(self):
        for family in (4, 5):
            with self.subTest(family=family):
                job = make_job(family)
                prompt, state = _build(job, open_streams(job))
                good = witness(job, state)
                self.assert_replay(job, good, F)
                other_stop = witness(job, state, stop=154827)
                choices = [Distribution({V - 1: 1, token: 1}) for token in other_stop]

                def greedy(prefix):
                    position = len(prefix) - len(prompt)
                    self.assertEqual(tuple(prefix), prompt + other_stop[:position])
                    return choices[position].choose(None, 0)

                self.assertEqual(history.run(job, greedy=greedy, **options(job)),
                                 HistoryResult(F, other_stop))
                for malformed in ((154820,), good[1:], (154842, *good), (154879, *good),
                                  (127, *good), (*good[:-1], 154829)):
                    self.assert_replay(job, malformed, 0)
                canonical = ascii_decode(good[1:-1], len(good) - 2)
                tail = canonical.split(",", 1)[1]
                for answer in (*(",".join((text, tail)) for text in
                                 ("+1", "01", "-0", " 1", "9223372036854775808",
                                  "-9223372036854775809")), canonical + ",1"):
                    self.assert_replay(job, witness_ids(answer, ascii_decode), 0)
                with self.assertRaises(InvalidCommitment):
                    history.replay(job, good, claimed_value=0, **options(job))
                with self.assertRaises(InvalidCommitment):
                    history.replay(job, (*good, 0), **options(job))
                with self.assertRaises(InvalidCommitment):
                    history.replay(job, good[:-1], **options(job))
                self.assertEqual(check(job, Call((), ascii_decode), state, StageCounters(job)), Fail())

    def test_unsupported_generator_refuses(self):
        for family in (4, 5):
            job = make_job(family, generator=2)
            assert_refusal(self, job, generate, open_streams(make_job(family)),
                           InputSink(job, lambda ids: None))
            assert_refusal(self, job, check, Answer("0"), FamilyState(), StageCounters(job))
            assert_refusal(self, job, witness, FamilyState())

    def test_out_of_range_levels_cannot_expand(self):
        for family in (4, 5):
            for level in (-1, 8):
                with self.subTest(family=family, level=level), self.assertRaises(ValueError):
                    make_job(family, level=level)
